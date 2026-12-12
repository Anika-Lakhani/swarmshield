"""Missions and the release loop.

A *deployment* is what's running: the target's `swarmshield/main` branch (upstream, plus every
merged fix and every developer push). Each *release* is one change to it: the upstream
baseline, then each (simulated) developer push. Each *mission* tests one release:

    start the app from main -> recon -> attack swarm -> healer team -> merge -> redeploy

Merging is the gate. In "human" mode a person approves; in "autopilot" mode the fixes merge
on their own, but only when every proven finding got a fix that passed review, a regression
test (failing before, passing after), a re-attack and every earlier test. Anything less waits
for a human, in either mode.

`ship()` simulates a developer pushing to main; with autopilot on, push -> attack -> heal ->
merge runs without anyone touching it. Merges write a PR description under `.data/prs/`
(opening real GitHub PRs is a later stage).
"""

import os
import secrets
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from contracts.labels import Verdict
from keewano.sqlite_store import SQLiteStore
from keewano.storage import EventStore
from swarm.attack import AttackSwarm, Finding
from swarm.client import Budget
from swarm.heal import (
    Drafter,
    GeminiDrafter,
    HealerTeam,
    ReferenceDrafter,
    replace_function,
    run_tests,
)
from swarm.locate import CodeMap, changed_functions
from swarm.log import SwarmLog
from swarm.target import Push, Target, TargetRuntime, load_pushes, load_target

DATA_DIR = Path(".data")
HEALERS = [
    {"name": "Drafter", "role": "writes the fix"},
    {"name": "Reviewer", "role": "checks the code rules"},
    {"name": "Tester", "role": "turns the proof into a test"},
    {"name": "Verifier", "role": "re-attacks, then commits"},
]
RUNNING = ("starting", "recon", "attacking", "healing")


def default_store(path: Path = DATA_DIR / "swarm-events.sqlite3") -> SQLiteStore:
    return SQLiteStore(path)


def pick_drafter(target: Target, offline: bool) -> tuple[Drafter, str]:
    """AI mode when a model key is set (and not --offline); demo mode otherwise.
    Returns (drafter, why) so the UI can say which mode it's in and why."""
    if offline:
        return ReferenceDrafter(target.id), "offline was requested"
    if not os.environ.get("GEMINI_API_KEY"):
        return ReferenceDrafter(target.id), "no GEMINI_API_KEY is set"
    try:
        return GeminiDrafter(), "GEMINI_API_KEY is set"
    except Exception as e:  # noqa: BLE001 (fall back to demo mode, and say why)
        return ReferenceDrafter(target.id), f"the model client failed to start ({e})"


def mode_info(drafter: Drafter, why: str) -> dict[str, Any]:
    ai = drafter.mode == "ai"
    return {
        "name": drafter.mode,
        "drafter": drafter.label,
        "why": why,
        "summary": (f"AI mode · {drafter.label} picks the function on the traced code path "
                    "and writes the fix") if ai else
                   ("Demo mode · fixes come from a hand-written reference library, used only "
                    "when their function is on the traced code path"),
    }


@dataclass
class Release:
    n: int
    kind: str  # upstream | push
    title: str
    author: str
    commit: str
    at: float = field(default_factory=time.time)
    diff: str = ""
    status: str = "untested"  # untested testing clean fixed needs_human
    mission_id: str = ""
    proven: int = 0
    fixed: int = 0
    merged_by: str = ""
    time_to_fix: float | None = None

    def to_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)


@dataclass
class Deployment:
    target: Target
    pushes: list[Push]
    autopilot: bool = False
    releases: list[Release] = field(default_factory=list)
    next_push: int = 0

    def upcoming(self) -> Push | None:
        return self.pushes[self.next_push % len(self.pushes)] if self.pushes else None


@dataclass
class Mission:
    id: str
    target: Target
    release: Release
    trigger: dict[str, Any] = field(default_factory=dict)
    autopilot: bool = False
    base: str = ""  # main's head when the mission started
    phase: str = "starting"  # starting recon attacking healing awaiting_approval done failed
    error: str = ""
    hold: str = ""  # why autopilot left it for a human
    log: SwarmLog | None = None
    swarm: AttackSwarm | None = None
    healers: HealerTeam | None = None
    findings: list[Finding] = field(default_factory=list)
    timings: dict[str, float] = field(default_factory=dict)
    pr: dict[str, Any] | None = None
    drafter: str = ""
    mode: dict[str, Any] = field(default_factory=dict)
    ai: Any = None  # the GeminiDrafter in AI mode, for its call count and cost

    def _findings(self) -> list[Finding]:
        """Proven findings so far: live from the blackboard while the attack runs."""
        if self.findings:
            return self.findings
        live = list(self.swarm.board.findings) if self.swarm else []
        return sorted(live, key=lambda f: f.at)

    def snapshot(self, since: int = 0) -> dict[str, Any]:
        log, swarm, healers = self.log, self.swarm, self.healers
        results = swarm.results if swarm else {}
        return {
            "id": self.id,
            "phase": self.phase,
            "error": self.error,
            "hold": self.hold,
            "autopilot": self.autopilot,
            "trigger": self.trigger,
            "release": self.release.to_dict(),
            "target": {"id": self.target.id, "name": self.target.name,
                       "author": self.target.author, "upstream": self.target.upstream,
                       "commit": self.target.pinned_commit[:7], "base_url": self.target.base_url},
            "elapsed": log.elapsed() if log else 0,
            "timings": self.timings,
            "requests": swarm.budget.used if swarm else 0,
            "events": log.event_count if log else 0,
            "agents": [a.to_dict() for a in swarm.agents.values()] if swarm else [],
            "healers": HEALERS,
            "drafter": self.drafter,
            "mode": self.mode,
            "ai_usage": ({"calls": self.ai.calls, "cost_usd": round(self.ai.cost, 4)}
                         if self.ai else None),
            "findings": [f.to_dict() for f in self._findings()],
            "checked": [{"scenario_id": k, "title": f.scenario.title, "verdict":
                         f.result.verdict.value, "summary": f.result.summary}
                        for k, f in results.items()],
            "fixes": {k: v.to_dict() for k, v in (healers.fixes if healers else {}).items()},
            "pr": self.pr,
            "feed": log.feed(since) if log else [],
        }


class Busy(RuntimeError):
    pass


class MissionControl:
    """Runs one mission at a time per process, in a background thread."""

    def __init__(self, store: EventStore | None = None, pace: float = 0.0,
                 offline: bool = False, data_dir: Path = DATA_DIR,
                 drafter_factory: Callable[[Target, bool], tuple[Drafter, str]] | None = None):
        self.store = store or default_store()
        self.pace = pace
        self.offline = offline
        self.data_dir = data_dir
        self.drafter_factory = drafter_factory  # tests inject a scripted model here
        self.missions: dict[str, Mission] = {}
        self.runtimes: dict[str, TargetRuntime] = {}
        self.deployments: dict[str, Deployment] = {}
        self._lock = threading.Lock()
        self._active: str | None = None
        self._modes: dict[str, dict[str, Any]] = {}

    # --- deployments -----------------------------------------------------------------------

    def runtime(self, target_id: str) -> TargetRuntime:
        if target_id not in self.runtimes:
            rt = TargetRuntime(load_target(target_id))
            self.runtimes[target_id] = rt
            self._fresh(target_id, rt)
        return self.runtimes[target_id]

    def _fresh(self, target_id: str, rt: TargetRuntime) -> Deployment:
        """Every process starts from upstream, so the demo always begins vulnerable."""
        if rt.is_installed():
            rt.reset_main()
        t = rt.target
        d = Deployment(t, load_pushes(target_id))
        d.releases.append(Release(0, "upstream", f"{t.name} as published by {t.author}",
                                  t.author, t.pinned_commit[:7]))
        self.deployments[target_id] = d
        return d

    def deployment(self, target_id: str) -> Deployment:
        self.runtime(target_id)
        return self.deployments[target_id]

    def state(self, target_id: str) -> dict[str, Any]:
        d = self.deployment(target_id)
        active = self.missions.get(self._active or "")
        nxt = d.upcoming()
        return {
            "autopilot": d.autopilot,
            "releases": [r.to_dict() for r in d.releases],
            "next_push": {"id": nxt.id, "title": nxt.title, "author": nxt.author} if nxt else None,
            "active": {"id": active.id, "phase": active.phase} if active else None,
            "mode": self.mode(target_id),
        }

    def mode(self, target_id: str) -> dict[str, Any]:
        """Which mode the next mission runs in (cached: it builds a model client)."""
        if target_id not in self._modes:
            drafter, why = (self.drafter_factory or pick_drafter)(
                self.runtime(target_id).target, self.offline)
            self._modes[target_id] = mode_info(drafter, why)
        return self._modes[target_id]

    def set_autopilot(self, target_id: str, on: bool) -> dict[str, Any]:
        self.deployment(target_id).autopilot = on
        return self.state(target_id)

    def _check_idle(self) -> None:
        active = self.missions.get(self._active or "")
        if active and active.phase in RUNNING:
            raise Busy(f"mission {active.id} is still running")
        if active and active.phase == "awaiting_approval":
            raise Busy("approve the waiting fixes first")

    def reset(self, target_id: str) -> dict[str, Any]:
        with self._lock:
            self._check_idle()
            self._active = None
            self._fresh(target_id, self.runtime(target_id))
        return self.state(target_id)

    # --- missions --------------------------------------------------------------------------

    def start(self, target_id: str, trigger: dict[str, Any] | None = None) -> Mission:
        with self._lock:
            self._check_idle()
            m = self._new(target_id, trigger)
            self._active = m.id
        threading.Thread(target=self._run, args=(m, self.runtime(target_id)), daemon=True).start()
        return m

    def run_sync(self, target_id: str, trigger: dict[str, Any] | None = None) -> Mission:
        with self._lock:
            self._check_idle()
            m = self._new(target_id, trigger)
            self._active = m.id
        self._run(m, self.runtime(target_id))
        return m

    def _new(self, target_id: str, trigger: dict[str, Any] | None) -> Mission:
        d = self.deployment(target_id)
        release = d.releases[-1]
        m = Mission(f"m-{secrets.token_hex(3)}", d.target, release, trigger or {"kind": "scan"},
                    autopilot=d.autopilot)
        if release.kind == "upstream":
            release.at = time.time()  # time-to-fix for the baseline counts from the scan
        release.mission_id, release.status = m.id, "testing"
        self.missions[m.id] = m
        return m

    def ship(self, target_id: str) -> Mission:
        """Simulate a developer pushing the next scripted change to main, then test it."""
        return self.start(target_id, self._push(target_id))

    def ship_sync(self, target_id: str) -> Mission:
        return self.run_sync(target_id, self._push(target_id))

    def _push(self, target_id: str) -> dict[str, Any]:
        with self._lock:
            self._check_idle()
            d, rt = self.deployment(target_id), self.runtime(target_id)
            push = d.upcoming()
            if push is None:
                raise RuntimeError(f"{target_id} has no scripted pushes")
            rt.checkout_main()
            source = replace_function(rt.read(push.file), push.function, push.code)
            commit = rt.developer_commit(push.file, source, push.title, push.author)
            release = Release(len(d.releases), "push", push.title,
                              push.author.split(" <")[0], commit,
                              diff=rt.diff(f"{commit}~1", commit))
            d.releases.append(release)
            d.next_push += 1
            # What the push touched, read from the commit itself (not from the push script).
            touched = changed_functions(rt.diff(f"{commit}~1", commit), rt.read)
        return {"kind": "push", "push": push.id, "title": push.title, "commit": commit,
                "author": release.author, "touched": [list(t) for t in touched]}

    def _run(self, m: Mission, rt: TargetRuntime) -> None:
        try:
            t = m.target
            m.base = rt.head(rt.MAIN)
            rt.branch_from_main(f"swarmshield/mission-{m.id}")
            rt.restart()
            self.store.setup((t.id,))
            m.log = SwarmLog(self.store, t.id, m.id, rt.revision())
            if m.trigger.get("kind") == "push":
                m.log.note("Orchestrator", f"New release {m.trigger['commit']}: "
                           f"“{m.trigger['title']}” by {m.trigger['author']}")
            budget = Budget(t.budget.max_requests, t.budget.max_seconds)
            m.swarm = AttackSwarm(t, m.log, budget, rt.upstream / t.openapi_path,
                                  pace=self.pace)
            m.phase = "recon"
            drafter, why = (self.drafter_factory or pick_drafter)(t, self.offline)
            m.drafter, m.mode = drafter.label, mode_info(drafter, why)
            m.ai = drafter if drafter.mode == "ai" else None
            m.log.note("Orchestrator", m.mode["summary"] + f" ({why})")
            self._regression_check(m, rt)
            code_map = CodeMap(rt.work, rt.work / t.openapi_path)
            scenarios = m.swarm.recon(self._priority(m, code_map))
            m.phase = "attacking"
            m.swarm.attack(scenarios)
            m.findings = sorted(m.swarm.board.findings, key=lambda f: f.at)
            m.timings["attack_done"] = m.log.elapsed()
            if m.findings:
                m.timings["first_finding"] = m.findings[0].at
            confirmed = [f for f in m.findings if f.result.verdict == Verdict.CONFIRMED]
            m.release.proven = len(confirmed)
            if not confirmed:
                m.release.status = "clean"
                rt.checkout_main()
                m.phase = "done"
                return
            m.phase = "healing"
            m.healers = HealerTeam(rt, m.swarm, m.log, drafter, code_map)
            m.healers.heal(confirmed)
            m.timings["healed"] = m.log.elapsed()
            fixes = list(m.healers.fixes.values())
            committed = [f for f in fixes if f.stage == "committed"]
            if not committed:
                m.release.status = "needs_human"
                m.phase = "done"
                return
            if m.autopilot and len(committed) == len(fixes):
                self._merge(m, "Autopilot")
            else:
                if m.autopilot:
                    m.hold = f"{len(fixes) - len(committed)} fix(es) need a human"
                    m.log.note("Autopilot", f"Holding for a human: {m.hold}")
                m.release.status = "needs_human"
                m.phase = "awaiting_approval"
        except Exception as e:  # noqa: BLE001 (surface any failure in the UI)
            m.phase, m.error = "failed", f"{type(e).__name__}: {e}"
            m.release.status = "needs_human"

    def _priority(self, m: Mission, code_map: CodeMap) -> dict[str, str]:
        """Scenarios whose traced code path includes a function the push changed."""
        touched = {(f, fn) for f, fn in m.trigger.get("touched", [])}
        if not touched:
            return {}
        assert m.log is not None
        m.log.note("Scout", "The push changed " + ", ".join(f"{f}:{fn}()" for f, fn in touched))
        out = {}
        for s in m.target.scenarios:
            hit = next((c for c in code_map.path_for(s.endpoint) if c.key in touched), None)
            if hit:
                out[s.id] = f"{s.endpoint} runs {hit.qualname}(), which the push changed"
        return out

    def _regression_check(self, m: Mission, rt: TargetRuntime) -> None:
        """Like CI on the release: run the regression tests earlier missions committed."""
        assert m.log is not None
        tests = rt.regression_tests()
        if not tests:
            return
        results = run_tests(rt, tests)
        failing = [Path(t).name for t, ok in results.items() if not ok]
        text = f"Regression suite: {len(tests) - len(failing)}/{len(tests)} pass"
        if failing:
            text += f"; failing: {', '.join(failing)}"
        m.swarm.board.post("Scout", "regression_suite", failing, text)  # type: ignore[union-attr]

    # --- merging -------------------------------------------------------------------------------

    def approve(self, mission_id: str) -> dict[str, Any]:
        """The human gate: merge the verified fixes into main and redeploy."""
        m = self.missions[mission_id]
        if m.phase != "awaiting_approval" or not m.healers or not m.log:
            raise RuntimeError("nothing is waiting for approval")
        return self._merge(m, "Human")

    def _merge(self, m: Mission, by: str) -> dict[str, Any]:
        assert m.healers and m.log
        rt = self.runtime(m.target.id)
        committed = [f for f in m.healers.fixes.values() if f.stage == "committed"]
        branch = rt.branch()
        number = len(list((self.data_dir / "prs").glob("*.md"))) + 1
        body = self._pr_body(m, committed, by)
        path = self.data_dir / "prs" / f"{m.target.id}-{number:03d}-{m.id}.md"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body)
        m.pr = {
            "number": number,
            "title": f"Fix {len(committed)} proven vulnerabilit"
                     f"{'y' if len(committed) == 1 else 'ies'} found by SwarmShield",
            "branch": branch,
            "base": m.base,
            "commits": rt.log(m.base),
            "stat": rt.diff(m.base, stat=True),
            "diff": rt.diff(m.base),
            "body": body,
            "file": str(path),
            "merged_by": by,
        }
        rt.merge_into_main(branch)
        rt.restart()  # redeploy main with the fixes
        m.pr["merged_into"] = f"{rt.MAIN} @ {rt.head()}"
        r = m.release
        r.fixed, r.merged_by, r.status = len(committed), by, "fixed"
        r.time_to_fix = round(time.time() - r.at, 1)
        m.log.heal(by, "merge", "PR", f"{by} merged {len(committed)} fixes (PR #{number}); "
                   f"redeployed {rt.head()}", True, {"branch": branch})
        m.phase = "done"
        return m.pr

    def _pr_body(self, m: Mission, committed: list, by: str) -> str:
        trigger = (f"Release: “{m.trigger['title']}” ({m.trigger['commit']}) by "
                   f"{m.trigger['author']}" if m.trigger.get("kind") == "push"
                   else f"Full scan of {m.target.name} at `{m.base}`")
        lines = [
            f"# Fix {len(committed)} proven vulnerabilities found by SwarmShield", "",
            f"Target: {m.target.name} ({m.target.upstream}) · {trigger}", "",
            "Every fix below was proven exploitable with real requests, drafted, reviewed, "
            "covered by a regression test that failed before the fix, and re-attacked after it.",
            f"Merged by: {by}", "",
            "| | Finding | Severity | Proof | Fix | Test |", "|---|---|---|---|---|---|",
        ]
        by_id = {f.scenario.id: f for f in m.findings}
        for st in committed:
            f = by_id[st.scenario_id]
            lines.append(
                f"| ✅ | **{f.scenario.title}** ({f.scenario.id}) | {f.scenario.severity} | "
                f"{len(f.result.steps)} requests by {f.agent} | `{f.scenario.fix.file}` "
                f"({st.author}) | `{st.test_file}` |"
            )
        rejected = [st for st in (m.healers.fixes.values() if m.healers else [])
                    if st.stage == "rejected"]
        if rejected:
            lines += ["", "Not included (needs a human):"]
            lines += [f"- {st.title}: {st.reason}" for st in rejected]
        lines += ["", f"Mission `{m.id}` · events in the store under tenant `{m.target.id}`, "
                  f"run `{m.id}`"]
        return "\n".join(lines) + "\n"

    def shutdown(self) -> None:
        for rt in self.runtimes.values():
            rt.stop()
