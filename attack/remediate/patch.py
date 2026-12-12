"""Code-patch remediation: propose a source edit for a confirmed weakness, validate it in code,
and hand back the patched source plus a unified diff for a human to approve.

Same contract as the planner: the model drafts, code decides. A proposal is a short list of
exact search/replace edits. It is accepted only if every edit lands once, inside the function
that holds the vulnerable code path, and the result still parses, adds no imports, and touches
none of the dangerous names below. Nothing here executes code; applying an approved patch is
the caller's job (sites/inprocess.py reloads the app from the patched source).
"""

import ast
import difflib
from dataclasses import dataclass, field
from typing import Protocol

from pydantic import BaseModel, ConfigDict, Field

from attack.agent.gemini import GeminiBase

PROMPT_VERSION = "patch-1"
MAX_EDITS = 6
MAX_EDIT_CHARS = 2500

# Names a remediation edit has no business introducing into a request handler.
FORBIDDEN_NAMES = frozenset(
    {
        "exec", "eval", "compile", "open", "__import__", "globals", "locals", "vars",
        "setattr", "delattr", "breakpoint", "input",
        "os", "sys", "subprocess", "socket", "shutil", "importlib", "builtins", "pickle",
        "ctypes", "threading", "multiprocessing", "pathlib", "httpx", "requests", "urllib",
    }
)
FLAG_MUTATORS = frozenset({"update", "clear", "pop", "popitem", "setdefault"})


class Edit(BaseModel):
    model_config = ConfigDict(extra="forbid")

    old: str = Field(description="Exact text to replace; must occur once in the file")
    new: str = Field(description="Replacement text")


class PatchProposal(BaseModel):
    model_config = ConfigDict(extra="forbid")

    edits: list[Edit]
    rationale: str


class FunctionSource(BaseModel):
    name: str
    start_line: int
    end_line: int
    source: str


class PatchRequest(BaseModel):
    customer_id: str
    scenario_id: str
    title: str
    invariant: str
    weakness_class: str
    flag: str
    file: str
    functions: list[FunctionSource]
    evidence: list[str] = []  # the check's request trail, one line per step


class PatchRejected(ValueError):
    pass


@dataclass
class ValidatedPatch:
    source: str
    diff: str
    functions: list[str]
    rationale: str
    patcher: str
    model: str | None = None
    fallback_reason: str | None = None
    edits: list[Edit] = field(default_factory=list)


# --- locating the vulnerable code ----------------------------------------------------------


def _parents(tree: ast.AST) -> dict[ast.AST, ast.AST]:
    return {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}


def locate_flag_functions(source: str, flag: str) -> list[FunctionSource]:
    """The innermost functions whose code reads `flags.get("<flag>")`: where the vulnerable
    branch lives, and therefore the only code a patch for that weakness may change."""
    tree = ast.parse(source)
    parents = _parents(tree)
    lines = source.splitlines(keepends=True)
    found: dict[str, FunctionSource] = {}
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Constant) and node.value == flag):
            continue
        call = parents.get(node)
        if not (
            isinstance(call, ast.Call)
            and isinstance(call.func, ast.Attribute)
            and call.func.attr == "get"
            and isinstance(call.func.value, ast.Name)
            and call.func.value.id == "flags"
        ):
            continue
        fn = call
        while fn is not None and not isinstance(fn, ast.FunctionDef | ast.AsyncFunctionDef):
            fn = parents.get(fn)
        if fn is None:
            continue
        start = min([fn.lineno] + [d.lineno for d in fn.decorator_list])
        found[fn.name] = FunctionSource(
            name=fn.name,
            start_line=start,
            end_line=fn.end_lineno,
            source="".join(lines[start - 1 : fn.end_lineno]),
        )
    return sorted(found.values(), key=lambda f: f.start_line)


# --- validation ----------------------------------------------------------------------------


def _offset(lines: list[str], line_no: int) -> int:
    return sum(len(x) for x in lines[: line_no - 1])


def _imports(tree: ast.AST) -> set[str]:
    out = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            out |= {a.name for a in node.names}
        elif isinstance(node, ast.ImportFrom):
            out |= {f"{node.module}.{a.name}" for a in node.names}
    return out


def _function_names(tree: ast.AST) -> list[str]:
    return sorted(
        n.name for n in ast.walk(tree) if isinstance(n, ast.FunctionDef | ast.AsyncFunctionDef)
    )


def _check_snippet(code: str) -> None:
    """Guardrails on the text an edit introduces."""
    try:
        tree = ast.parse(code)
    except SyntaxError:
        # Edits are fragments (an `if` header, half a block); check names textually instead.
        tree = None
    if tree is not None:
        for node in ast.walk(tree):
            if isinstance(node, ast.Name) and node.id in FORBIDDEN_NAMES:
                raise PatchRejected(f"edit uses forbidden name {node.id!r}")
            if isinstance(node, ast.Attribute) and node.attr.startswith("__"):
                raise PatchRejected(f"edit uses dunder attribute {node.attr!r}")
    for name in FORBIDDEN_NAMES:
        for token in (f"{name}(", f"{name}.", f"import {name}"):
            if token in code:
                raise PatchRejected(f"edit uses forbidden name {name!r}")
    if "__" in code.replace("__name__", ""):
        raise PatchRejected("edit uses a dunder name")


def _flag_writes(tree: ast.AST) -> int:
    """How many places write to or mutate `flags` (the registry /__meta reports)."""
    n = 0
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign | ast.AugAssign | ast.AnnAssign):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for t in targets:
                base = t.value if isinstance(t, ast.Subscript) else t
                n += isinstance(base, ast.Name) and base.id == "flags"
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr in FLAG_MUTATORS
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "flags"
        ):
            n += 1
    return n


def validate(
    source: str, proposal: PatchProposal, functions: list[FunctionSource], file: str
) -> tuple[str, str]:
    """Apply the edits to `source` if they pass every rule. Returns (patched, unified diff)."""
    if not proposal.edits:
        raise PatchRejected("no edits")
    if len(proposal.edits) > MAX_EDITS:
        raise PatchRejected(f"more than {MAX_EDITS} edits")
    lines = source.splitlines(keepends=True)
    spans = [(_offset(lines, f.start_line), _offset(lines, f.end_line + 1)) for f in functions]
    placed: list[tuple[int, int, str]] = []
    for e in proposal.edits:
        if not e.old.strip():
            raise PatchRejected("edit with empty `old`")
        if len(e.old) > MAX_EDIT_CHARS or len(e.new) > MAX_EDIT_CHARS:
            raise PatchRejected("edit too large")
        count = source.count(e.old)
        if count != 1:
            raise PatchRejected(f"`old` text found {count} times (must be exactly once)")
        start = source.index(e.old)
        end = start + len(e.old)
        if not any(lo <= start and end <= hi for lo, hi in spans):
            raise PatchRejected("edit falls outside the vulnerable function(s)")
        _check_snippet(e.new)
        placed.append((start, end, e.new))
    placed.sort()
    for (_, a_end, _), (b_start, _, _) in zip(placed, placed[1:], strict=False):
        if b_start < a_end:
            raise PatchRejected("edits overlap")

    patched = source
    for start, end, new in reversed(placed):
        patched = patched[:start] + new + patched[end:]
    if patched == source:
        raise PatchRejected("edits change nothing")
    try:
        before, after = ast.parse(source), ast.parse(patched)
    except SyntaxError as e:
        raise PatchRejected(f"patched file does not parse: {e.msg} (line {e.lineno})") from e
    if _imports(after) != _imports(before):
        raise PatchRejected("patch changes imports")
    if _function_names(after) != _function_names(before):
        raise PatchRejected("patch adds, removes or renames functions")
    if _flag_writes(after) > _flag_writes(before):
        # A fix must change behaviour, not the flag registry or what /__meta reports.
        raise PatchRejected("patch writes to flags")
    diff = "".join(
        difflib.unified_diff(
            source.splitlines(keepends=True),
            patched.splitlines(keepends=True),
            fromfile=f"a/{file}",
            tofile=f"b/{file}",
            n=2,
        )
    )
    return patched, diff


# --- patchers ------------------------------------------------------------------------------


class Patcher(Protocol):
    name: str

    def propose(self, request: PatchRequest) -> tuple[PatchProposal | None, str | None]: ...


_SQL_HEAD = '"SELECT id, title FROM articles WHERE status = \'published\' "\n'
_SQL_HEAD_16 = " " * 16 + _SQL_HEAD

# Hand-written reference fixes: the minimal edit a reviewer would expect for each weakness.
# Used offline, and as the fallback when a model's patch fails validation.
REFERENCE_FIXES: dict[str, PatchProposal] = {
    "idor_orders": PatchProposal(
        rationale="Always enforce ownership: drop the branch that skips the owner check.",
        edits=[
            Edit(
                old=(
                    "        # VULNERABLE BUILD (idor_orders): only existence is checked, not "
                    "ownership.\n"
                    '        check_owner = not flags.get("idor_orders", False)\n'
                    "        if order is None or (check_owner and order.owner_user_id != "
                    "user.user_id):\n"
                ),
                new="        if order is None or order.owner_user_id != user.user_id:\n",
            )
        ],
    ),
    "login_rate_limit_off": PatchProposal(
        rationale="The attempt limiter must not be switchable; enforce it unconditionally.",
        edits=[
            Edit(
                old='        return not flags.get("login_rate_limit_off", False)\n',
                new="        return True  # attempt limiting is always on\n",
            )
        ],
    ),
    "weak_password_reset": PatchProposal(
        rationale="Reset tokens must be unguessable; remove the sequential-token code path.",
        edits=[
            Edit(
                old=(
                    '        if flags.get("weak_password_reset", False):\n'
                    "            with lock:  # VULNERABLE BUILD: sequential, so one token reveals "
                    "the next\n"
                    "                next_weak_token[0] += 1\n"
                    '                return f"{next_weak_token[0]:06d}"\n'
                ),
                new="",
            )
        ],
    ),
    "broken_object_authz": PatchProposal(
        rationale="Always enforce the tenant boundary on account reads.",
        edits=[
            Edit(
                old=(
                    "        # VULNERABLE BUILD (broken_object_authz): the tenant check is "
                    "skipped.\n"
                    '        check_tenant = not flags.get("broken_object_authz", False)\n'
                    "        if account is None or (check_tenant and account.org_id != "
                    "u.org_id):\n"
                ),
                new="        if account is None or account.org_id != u.org_id:\n",
            )
        ],
    ),
    "role_escalation": PatchProposal(
        rationale="Require the admin role; being logged in is not authorization.",
        edits=[
            Edit(
                old=(
                    "        # VULNERABLE BUILD (role_escalation): authenticated is treated as "
                    "authorized.\n"
                    '        if u.role != "admin" and not flags.get("role_escalation", False):\n'
                ),
                new='        if u.role != "admin":\n',
            )
        ],
    ),
    "ssrf_callback": PatchProposal(
        rationale="Validate every outbound destination; never skip the internal-host check.",
        edits=[
            Edit(
                old=(
                    '        if not flags.get("ssrf_callback", False):  # patched build '
                    "validates the destination\n"
                    "            ok, why = outbound_allowed(callback_url)\n"
                    "            if not ok:\n"
                    "                emit(\n"
                    '                    request, "webhook.test", "/api/webhooks/test", '
                    '"deny",\n'
                    "                    user_id=u.user_id, host=host, reason=why,\n"
                    "                )\n"
                    '                raise HTTPException(400, f"callback_url refused: {why}")\n'
                ),
                new=(
                    "        ok, why = outbound_allowed(callback_url)\n"
                    "        if not ok:\n"
                    "            emit(\n"
                    '                request, "webhook.test", "/api/webhooks/test", "deny",\n'
                    "                user_id=u.user_id, host=host, reason=why,\n"
                    "            )\n"
                    '            raise HTTPException(400, f"callback_url refused: {why}")\n'
                ),
            )
        ],
    ),
    "unsafe_input_handling": PatchProposal(
        rationale="Bind the search term as a query parameter; never paste input into SQL.",
        edits=[
            Edit(
                old=(
                    '        if flags.get("unsafe_input_handling", False):\n'
                    "            # VULNERABLE BUILD: the search term is pasted into the SQL text.\n"
                    "            sql = (\n"
                    + _SQL_HEAD_16
                    + "                f\"AND title LIKE '%{q}%' ORDER BY id\"\n"
                    "            )\n"
                    "            params: tuple = ()\n"
                    "        else:\n"
                    "            sql = (\n"
                    + _SQL_HEAD_16
                    + '                "AND title LIKE ? ORDER BY id"\n'
                    "            )\n"
                    '            params = (f"%{q}%",)\n'
                ),
                new=(
                    "        sql = (\n"
                    + " " * 12
                    + _SQL_HEAD
                    + '            "AND title LIKE ? ORDER BY id"\n'
                    "        )\n"
                    '        params = (f"%{q}%",)\n'
                ),
            )
        ],
    ),
    "missing_output_encoding": PatchProposal(
        rationale="Always HTML-encode user text before it goes into the page.",
        edits=[
            Edit(
                old=(
                    '        if flags.get("missing_output_encoding", False):\n'
                    "            body = text  # VULNERABLE BUILD: user markup goes into the page "
                    "as-is\n"
                    "        else:\n"
                    "            body = html.escape(text)\n"
                ),
                new="        body = html.escape(text)\n",
            )
        ],
    ),
    "insecure_upload_path": PatchProposal(
        rationale="Store uploads under server-chosen names; ignore client path components.",
        edits=[
            Edit(
                old=(
                    '        if flags.get("insecure_upload_path", False):\n'
                    "            # VULNERABLE BUILD: the client's filename is joined onto the "
                    "upload root.\n"
                    "            return posixpath.normpath(posixpath.join(UPLOAD_ROOT, filename))\n"
                ),
                new="",
            )
        ],
    ),
}


class ReferencePatcher:
    name = "reference"

    def propose(self, request: PatchRequest) -> tuple[PatchProposal | None, str | None]:
        fix = REFERENCE_FIXES.get(request.flag)
        return (fix, None) if fix else (None, f"no reference fix for {request.flag}")


SYSTEM_PROMPT = (
    "You are a defensive security engineer fixing OUR OWN deliberately vulnerable demo app. "
    "A weakness was CONFIRMED by a behavioural test; its request trail is included. You are "
    "given only the function(s) that contain the vulnerable code path. Write the smallest "
    "source edit that makes the code enforce the security invariant in every configuration: "
    "the vulnerable path must be removed, not toggled. Rules: each edit is an exact "
    "search/replace; `old` must be copied verbatim from the given source (whitespace "
    "included) and occur exactly once; edit only inside the given functions; keep function "
    "names and signatures; add no imports; never read or write `flags` except to delete the "
    "vulnerable branch; preserve existing logging calls. Reply with JSON only: "
    '{"edits": [{"old": ..., "new": ...}], "rationale": <one sentence>}.'
)


def build_user_message(r: PatchRequest) -> str:
    parts = [
        f"scenario: {r.scenario_id}: {r.title}",
        f"weakness class: {r.weakness_class}",
        f"security invariant to restore: {r.invariant}",
        f"file: {r.file}",
        "behavioural evidence (the confirmed attack):",
        *[f"  {line}" for line in r.evidence],
        "",
    ]
    for f in r.functions:
        parts += [f"--- function {f.name} (lines {f.start_line}-{f.end_line}) ---", f.source]
    return "\n".join(parts)


class GeminiPatcher(GeminiBase):
    name = "gemini"

    def propose(self, request: PatchRequest) -> tuple[PatchProposal | None, str | None]:
        output, _cost, error = self.generate_json(
            SYSTEM_PROMPT, build_user_message(request), PatchProposal
        )
        return output, error


def propose_patch(
    request: PatchRequest, source: str, patcher: Patcher, fallback: Patcher | None = None
) -> ValidatedPatch:
    """Ask `patcher`; validate in code; if the proposal is missing or rejected, fall back to
    the reference fix and say why. Raises PatchRejected only if nothing valid is available."""
    fallback = fallback or ReferencePatcher()
    proposal, error = patcher.propose(request)
    reason = error
    if proposal is not None:
        try:
            patched, diff = validate(source, proposal, request.functions, request.file)
            return ValidatedPatch(
                patched, diff, [f.name for f in request.functions], proposal.rationale,
                patcher.name, getattr(patcher, "model", None), edits=proposal.edits,
            )
        except PatchRejected as e:
            reason = f"{patcher.name} patch rejected: {e}"
    if patcher.name == fallback.name:
        raise PatchRejected(reason or "no patch proposed")
    proposal, error = fallback.propose(request)
    if proposal is None:
        raise PatchRejected(reason or error or "no patch proposed")
    patched, diff = validate(source, proposal, request.functions, request.file)
    return ValidatedPatch(
        patched, diff, [f.name for f in request.functions], proposal.rationale, fallback.name,
        fallback_reason=reason or f"{patcher.name} proposed nothing", edits=proposal.edits,
    )
