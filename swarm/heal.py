"""The healer team: four agents that turn a proven finding into a verified, committed fix.

    Drafter   traces the attacked endpoint to its code (spec handler -> call graph), then
              AI mode: the model picks the function on that path and writes the fix;
              demo mode: a hand-written reference fix, used only if its function is on
              the traced path
    Reviewer  code rules: parses, stays inside that function, no new imports, no dangerous
              calls, and never leans on the target's global "vulnerable" switch
    Tester    turns the proof into a regression test; it must FAIL on the current code
    Verifier  applies the fix, restarts the app, re-attacks it, runs the new test and every
              earlier one, then commits. Anything that fails is rolled back.

Drafting, review and test writing run in parallel across findings; verification is
serialised (one running app, and fixes to the same file must land one at a time). The
Reviewer's rejection goes back to the Drafter once for a revision.
"""

import ast
import json
import textwrap
import threading
import warnings
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any, Protocol

from pydantic import BaseModel, ConfigDict, Field

from attack.agent.gemini import GeminiBase
from attack.remediate.patch import Edit, FunctionSource, PatchProposal, PatchRejected, validate
from contracts.labels import Verdict
from swarm.attack import AttackSwarm, Finding
from swarm.fixes import REFERENCE_FIXES
from swarm.locate import Candidate, CodeMap
from swarm.log import SwarmLog
from swarm.regression import test_path, write_test
from swarm.target import TargetRuntime

# Runs regression test files in the target's own Python; prints {file: passed} as JSON.
RUNNER = """
import importlib.util, io, json, sys, unittest
out = {}
for i, path in enumerate(sys.argv[1:]):
    try:
        spec = importlib.util.spec_from_file_location(f"swarmshield_test_{i}", path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        suite = unittest.defaultTestLoader.loadTestsFromModule(mod)
        out[path] = unittest.TextTestRunner(stream=io.StringIO()).run(suite).wasSuccessful()
    except Exception:
        out[path] = False
print(json.dumps(out))
"""

SWITCH = "vuln"  # VAmPI's global "be vulnerable" variable; a fix may never depend on it


def parse(source: str) -> ast.Module:
    """ast.parse, quietly: target code may have its own warnings (e.g. regex escapes)."""
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", SyntaxWarning)
        return ast.parse(textwrap.dedent(source))


def run_tests(runtime: TargetRuntime, rels: list[str]) -> dict[str, bool]:
    """Run regression test files in one process of the target's own Python."""
    if not rels:
        return {}
    out = runtime.run_python(["-c", RUNNER, *rels])
    try:
        return json.loads(out.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        return dict.fromkeys(rels, False)


def replace_function(source: str, name: str, code: str) -> str:
    """Swap one function's source for `code` (used by the simulated developer pushes)."""
    fn = locate(source, name)
    lines = source.splitlines(keepends=True)
    return "".join(lines[: fn.start_line - 1]) + code + "".join(lines[fn.end_line:])


def locate(source: str, name: str) -> FunctionSource:
    tree = parse(source)
    found = [n for n in ast.walk(tree)
             if isinstance(n, ast.FunctionDef | ast.AsyncFunctionDef) and n.name == name]
    if len(found) != 1:
        raise PatchRejected(f"expected one function named {name!r}, found {len(found)}")
    node = found[0]
    lines = source.splitlines(keepends=True)
    end = node.end_lineno or node.lineno
    return FunctionSource(name=name, start_line=node.lineno, end_line=end,
                          source="".join(lines[node.lineno - 1:end]))


@dataclass
class Draft:
    proposal: PatchProposal
    author: str  # "reference fix" | "Gemini (<model>)"
    file: str
    function: str
    located: str  # how the function was chosen, for the UI and the commit message


class NoFix(Exception):
    """The drafter has no fix to offer (the reason is shown to the user)."""


class Drafter(Protocol):
    label: str
    mode: str  # "ai" | "demo"

    def draft(self, finding: Finding, candidates: list[Candidate], feedback: str | None
              ) -> Draft: ...


def _path(c: Candidate) -> str:
    return " → ".join(f"{q}()" for q in c.via)


class ReferenceDrafter:
    """Demo mode: no model. The fix comes from a hand-written library, and is used only if the
    function it replaces is on the code path traced from the attacked endpoint."""

    label = "reference fix"
    mode = "demo"

    def __init__(self, target_id: str):
        self.target_id = target_id
        self.fixes = REFERENCE_FIXES.get(target_id, {})

    def draft(self, finding, candidates, feedback=None):
        s = finding.scenario
        new = self.fixes.get(s.id)
        if new is None:
            raise NoFix(f"no reference fix for {s.id} (demo mode has no model to write one)")
        if feedback:
            raise NoFix(f"a reference fix has nothing to revise: {feedback}")
        hit = next((c for c in candidates if c.key == (s.fix.file, s.fix.function)), None)
        if hit is None:
            raise NoFix(f"the reference fix for {s.fix.function}() is not on the traced path")
        return Draft(PatchProposal(edits=[Edit(old=hit.source, new=new)],
                                   rationale="hand-written reference fix"), self.label,
                     hit.file, hit.function,
                     f"traced {_path(hit)}; reference fix for {hit.qualname}()")


class GeminiFix(BaseModel):
    model_config = ConfigDict(extra="forbid")

    candidate: int = Field(description="Number of the function to fix, from the list")
    why_here: str = Field(description="One sentence: why the flaw lives in this function")
    edits: list[Edit] = Field(description="Exact-text replacements inside that one function")
    rationale: str


SYSTEM = """You are the Drafter on a security healer team. A vulnerability was PROVEN with real
requests against a running app. You get the proof and the functions on the attacked endpoint's
code path (traced from the API spec's handler through its calls). First decide which ONE
function holds the flaw, then fix it there.
Return edits as exact-text replacements: each `old` must be text copied verbatim from that
function (it must occur exactly once in the file), each `new` its replacement. Keep the
function's name and signature. Do not add imports. Never use, read or change the variable
`vuln` (the app's global vulnerability switch): the fix must make the code safe no matter how
that switch is set. Keep the feature working for its rightful user. Keep the edit small and add
one short comment saying what it fixes."""


class GeminiDrafter(GeminiBase):
    """AI mode: the model picks the function from the traced candidates and writes the fix."""

    mode = "ai"

    def __init__(self, client: Any = None, model: str | None = None):
        super().__init__(client, model)
        self.label = f"Gemini ({self.model})"
        self.cost = 0.0
        self.calls = 0

    def prompt(self, finding, candidates, feedback=None) -> str:
        s = finding.scenario
        proof = "\n".join(f"- {step['method']} {step['path']} -> {step['status']} ({step['note']})"
                          for step in finding.result.steps)
        chain = " → ".join(finding.result.chain)
        funcs = "\n\n".join(
            f"[{i}] {c.label()}  (path: {_path(c)})\n```python\n{c.source}```"
            for i, c in enumerate(candidates))
        out = (
            f"Finding: {s.title}\nEndpoint attacked: {s.endpoint}\n"
            f"Invariant that must hold: {s.invariant}\nOWASP: {s.owasp}\n\n"
            f"Attack chain: {chain}\nRequests:\n{proof}\n\n"
            f"Functions on the code path:\n\n{funcs}\n"
        )
        if feedback:
            out += f"\nThe Reviewer rejected your previous draft: {feedback}\nRevise it."
        return out

    def draft(self, finding, candidates, feedback=None):
        if not candidates:
            raise NoFix("no code path found for the attacked endpoint")
        out, cost, error = self.generate_json(
            SYSTEM, self.prompt(finding, candidates, feedback), GeminiFix)
        self.cost += cost
        self.calls += 1
        if out is None:
            raise NoFix(f"the model gave no usable answer ({error})")
        if not 0 <= out.candidate < len(candidates):
            raise NoFix(f"the model chose function #{out.candidate}, which isn't on the path")
        c = candidates[out.candidate]
        return Draft(PatchProposal(edits=out.edits, rationale=out.rationale), self.label,
                     c.file, c.function, f"{self.model} chose {c.qualname}(): {out.why_here}")


def review(source: str, draft: Draft, function: FunctionSource, file: str
           ) -> tuple[str, str, list[str]]:
    """The Reviewer. Returns (patched source, diff, rules passed) or raises PatchRejected."""
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", SyntaxWarning)
        patched, diff = validate(source, draft.proposal, [function], file)
    after = locate(patched, function.name)
    used = {n.id for n in ast.walk(parse(after.source)) if isinstance(n, ast.Name)}
    if SWITCH in used:
        raise PatchRejected("the fix still depends on the app's global vulnerable switch")
    for node in ast.walk(parse(patched)):
        if isinstance(node, ast.Assign | ast.AugAssign):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            if any(isinstance(t, ast.Name) and t.id == SWITCH for t in targets):
                raise PatchRejected("the fix changes the app's global vulnerable switch")
    rules = ["parses", f"only changes {function.name}()", "no new imports",
             "no dangerous calls", "doesn't touch the vulnerable switch"]
    return patched, diff, rules


@dataclass
class FixState:
    scenario_id: str
    title: str
    stage: str = "queued"  # queued drafting reviewing testing verifying committed rejected
    author: str = ""
    file: str = ""
    function: str = ""
    located: str = ""
    candidates: list[str] = field(default_factory=list)
    diff: str = ""
    rules: list[str] = field(default_factory=list)
    test_file: str = ""
    test_failed_before: bool | None = None
    reattack: str = ""
    test_passed_after: bool | None = None
    earlier_tests: int = 0
    commit: str = ""
    reason: str = ""
    steps: list[dict[str, Any]] = field(default_factory=list)  # timeline for the UI

    def mark(self, agent: str, text: str, ok: bool = True) -> None:
        self.steps.append({"agent": agent, "text": text, "ok": ok})

    def to_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)


@dataclass
class _Prepared:
    finding: Finding
    draft: Draft
    test_source: str


class HealerTeam:
    def __init__(
        self,
        runtime: TargetRuntime,
        swarm: AttackSwarm,
        log: SwarmLog,
        drafter: Drafter,
        code_map: CodeMap | None = None,
        on_change: Callable[[], None] = lambda: None,
    ):
        self.runtime = runtime
        self.target = runtime.target
        self.swarm = swarm
        self.log = log
        self.drafter = drafter
        self.code_map = code_map
        self.on_change = on_change
        self.fixes: dict[str, FixState] = {}
        self.suite: list[str] = []  # regression tests on the branch (from earlier releases too)
        self._verify_lock = threading.Lock()

    # --- draft, review, write the test (parallel) ----------------------------------------

    def _prepare(self, f: Finding) -> _Prepared | None:
        try:
            return self._prepare_one(f)
        except Exception as e:  # noqa: BLE001 (one bad finding must not stop the team)
            st = self.fixes[f.scenario.id]
            st.stage, st.reason = "rejected", f"{type(e).__name__}: {e}"
            st.mark("Drafter", f"Gave up: {st.reason}", ok=False)
            self.on_change()
            return None

    def _prepare_one(self, f: Finding) -> _Prepared | None:
        s = f.scenario
        st = self.fixes[s.id]
        st.stage = "drafting"
        candidates = self.code_map.path_for(s.endpoint) if self.code_map else []
        st.candidates = [c.label() for c in candidates]
        if candidates:
            st.mark("Drafter", f"Traced {s.endpoint} → {len(candidates)} functions on the path")
        self.on_change()
        feedback = None
        for attempt in (1, 2):
            try:
                draft = self.drafter.draft(f, candidates, feedback)
            except NoFix as e:
                st.stage, st.reason = "rejected", str(e)
                st.mark("Drafter", f"No fix: {e}", ok=False)
                self.log.heal("Drafter", "draft", s.id, f"No fix: {e}", False)
                self.on_change()
                return None
            source = self.runtime.read(draft.file)
            function = locate(source, draft.function)
            st.author, st.file, st.function, st.located = (
                draft.author, draft.file, draft.function, draft.located)
            verb = "Revised" if attempt == 2 else "Drafted"
            st.mark("Drafter", f"{verb} a fix to {draft.function}() ({draft.author})")
            self.log.heal("Drafter", "draft", s.id,
                          f"{verb} a fix to {draft.file}:{draft.function}()", True,
                          {"author": draft.author, "rationale": draft.proposal.rationale,
                           "located": draft.located, "candidates": st.candidates})
            st.stage = "reviewing"
            self.on_change()
            try:
                _, diff, rules = review(source, draft, function, draft.file)
            except PatchRejected as e:
                feedback = str(e)
                st.mark("Reviewer", f"Rejected: {e}", ok=False)
                self.log.heal("Reviewer", "review", s.id, f"Rejected: {e}", False)
                continue
            st.diff, st.rules = diff, rules
            st.mark("Reviewer", f"Approved: {len(rules)} code rules pass")
            self.log.heal("Reviewer", "review", s.id, "Approved the draft", True,
                          {"rules": rules})
            st.stage = "testing"
            st.test_file = test_path(s)
            test_source = write_test(self.target, s)
            st.mark("Tester", f"Wrote {st.test_file} from the proof")
            self.log.heal("Tester", "test", s.id, f"Wrote regression test {st.test_file}", True)
            self.on_change()
            return _Prepared(f, draft, test_source)
        st.stage, st.reason = "rejected", feedback or "rejected"
        self.on_change()
        return None

    # --- verify and commit (serialised) --------------------------------------------------

    def _run_tests(self, rels: list[str]) -> dict[str, bool]:
        return run_tests(self.runtime, rels)

    def _verify(self, p: _Prepared) -> None:
        s = p.finding.scenario
        st = self.fixes[s.id]
        with self._verify_lock:
            st.stage = "verifying"
            self.on_change()
            files = [p.draft.file, st.test_file]
            self.runtime.write(st.test_file, p.test_source)
            # 1. The new test must catch the bug on the current (vulnerable) code.
            others = [t for t in self.suite if t != st.test_file]
            before = self._run_tests([st.test_file, *others])
            failed_before = not before.get(st.test_file, False)
            baseline = [t for t in others if before.get(t)]
            st.test_failed_before = failed_before
            if not failed_before:
                return self._reject(st, files, "the new test passes on the vulnerable code, "
                                    "so it wouldn't catch this bug")
            st.mark("Verifier", "New test fails on the current code ✓")
            self.log.heal("Verifier", "verify", s.id, "Regression test fails before the fix",
                          True)
            # 2. Apply (to the file as it is now: an earlier fix may have changed it), restart,
            #    re-attack.
            source = self.runtime.read(p.draft.file)
            try:
                patched, st.diff, _ = review(source, p.draft, locate(source, p.draft.function),
                                             p.draft.file)
            except PatchRejected as e:
                return self._reject(st, files, f"no longer applies: {e}")
            self.runtime.write(p.draft.file, patched)
            try:
                self.runtime.restart()
            except Exception as e:  # noqa: BLE001 (the patched app would not start)
                return self._reject(st, files, f"the app would not start with the fix: {e}")
            result = self.swarm.rerun(s)
            st.reattack = result.verdict.value
            if result.verdict != Verdict.NOT_REPRODUCED:
                return self._reject(st, files, f"re-attack: {result.summary}")
            st.mark("Verifier", f"Re-attacked: blocked ✓ ({result.summary})")
            self.log.heal("Verifier", "verify", s.id, f"Re-attack blocked: {result.summary}",
                          True, {"requests": len(result.steps)})
            # 3. The new test passes, and so does every earlier one.
            after = self._run_tests([st.test_file, *baseline])
            st.test_passed_after = after.get(st.test_file, False)
            if not st.test_passed_after:
                return self._reject(st, files, "the new test still fails with the fix")
            broken = [t for t in baseline if not after.get(t)]
            st.earlier_tests = len(baseline)
            if broken:
                return self._reject(st, files, f"the fix breaks an earlier fix ({broken[0]})")
            extra = f", {st.earlier_tests} earlier tests still pass" if st.earlier_tests else ""
            st.mark("Verifier", f"New test passes{extra} ✓")
            # 4. Commit to the mission branch.
            st.commit = self.runtime.commit(files, self._message(p.finding, st))
            if st.test_file not in self.suite:
                self.suite.append(st.test_file)
            st.stage = "committed"
            st.mark("Verifier", f"Committed {st.commit}")
            self.log.heal("Verifier", "commit", s.id, f"Committed {st.commit}", True,
                          {"files": files})
            self.on_change()

    def _reject(self, st: FixState, files: list[str], reason: str) -> None:
        self.runtime.discard(*files)
        try:
            self.runtime.restart()
        except Exception as e:  # noqa: BLE001
            self.log.note("Verifier", f"restart after rollback failed: {e}")
        st.stage, st.reason = "rejected", reason
        st.mark("Verifier", f"Rolled back: {reason}", ok=False)
        self.log.heal("Verifier", "verify", st.scenario_id, f"Rolled back: {reason}", False)
        self.on_change()

    def _message(self, f: Finding, st: FixState) -> str:
        s = f.scenario
        return (
            f"Fix {s.id}: {s.title}\n\n"
            f"Proven by SwarmShield ({f.agent}) with {len(f.result.steps)} requests: "
            f"{f.result.summary}.\nRe-attacked after this change: not reproduced.\n\n"
            f"Invariant: {s.invariant}\nOWASP: {s.owasp}\n"
            f"Regression test: {st.test_file} (fails before, passes after)\n"
            f"Fixed in: {st.file}:{st.function}() ({st.located})\n"
            f"Drafted by: {st.author}\nReviewed: {', '.join(st.rules)}\n"
        )

    # --- the team ------------------------------------------------------------------------

    def heal(self, findings: list[Finding]) -> dict[str, FixState]:
        order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        findings = sorted(findings, key=lambda f: order[f.scenario.severity])
        self.suite = self.runtime.regression_tests()
        if self.code_map is None:
            self.code_map = CodeMap(self.runtime.work, self.runtime.work / self.target.openapi_path)
        for f in findings:
            self.fixes[f.scenario.id] = FixState(f.scenario.id, f.scenario.title)
        self.on_change()
        with ThreadPoolExecutor(max_workers=max(1, len(findings))) as pool:
            prepared = list(pool.map(self._prepare, findings))
        for p in prepared:
            if p is not None:
                self._verify(p)
        return self.fixes
