"""Find the code behind a finding, and the code a change touched, from the source itself.

Both modes use this; nothing here reads the scenario's `fix:` hint.

- `CodeMap.path_for("GET /books/v1/{book_title}")` follows the OpenAPI spec's operationId to the
  handler, then the handler's calls (to depth 3) through the project's own functions and
  methods. Those are the candidate functions for a fix, in call order, handler first.
- `changed_functions(diff, sources)` maps a unified diff's changed lines to the functions that
  contain them: what a push actually touched.
"""

import ast
import re
import warnings
from dataclasses import dataclass, field
from pathlib import Path

import yaml

SKIP_DIRS = {".git", ".venv", "venv", "tests", "node_modules", "__pycache__"}
MAX_DEPTH = 3
MAX_CANDIDATES = 12


@dataclass
class Candidate:
    file: str
    function: str  # bare name, as heal.locate() takes it
    qualname: str  # Class.method or function
    start_line: int
    end_line: int
    source: str
    via: list[str] = field(default_factory=list)  # call path from the handler

    @property
    def key(self) -> tuple[str, str]:
        return (self.file, self.function)

    def label(self) -> str:
        return f"{self.file}:{self.qualname}()"


def _parse(source: str) -> ast.Module:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", SyntaxWarning)
        return ast.parse(source)


@dataclass
class _Def:
    file: str
    qualname: str
    node: ast.FunctionDef | ast.AsyncFunctionDef
    lines: list[str]

    @property
    def name(self) -> str:
        return self.node.name

    def candidate(self, via: list[str]) -> Candidate:
        start = self.node.lineno  # the `def` line, like heal.locate (decorators stay put)
        end = self.node.end_lineno or start
        return Candidate(self.file, self.name, self.qualname, start, end,
                         "".join(self.lines[start - 1:end]), via)


class CodeMap:
    """An index of the project's functions and methods, plus its API spec."""

    def __init__(self, root: Path, spec_path: Path):
        self.root = root
        self.functions: dict[str, list[_Def]] = {}  # module-level, by name
        self.methods: dict[str, list[_Def]] = {}  # by method name
        self.classes: dict[str, dict[str, _Def]] = {}  # class -> method -> def
        self.modules: dict[str, dict[str, _Def]] = {}  # dotted module -> function -> def
        for path in sorted(root.rglob("*.py")):
            rel = path.relative_to(root)
            if any(part in SKIP_DIRS for part in rel.parts):
                continue
            self._index(rel.as_posix(), path.read_text())
        self.spec = yaml.safe_load(spec_path.read_text()) if spec_path.exists() else {}

    def _index(self, rel: str, source: str) -> None:
        try:
            tree = _parse(source)
        except SyntaxError:
            return
        lines = source.splitlines(keepends=True)
        module = rel.removesuffix(".py").replace("/", ".")
        mod = self.modules.setdefault(module, {})
        for node in tree.body:
            if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
                d = _Def(rel, node.name, node, lines)
                self.functions.setdefault(node.name, []).append(d)
                mod[node.name] = d
            elif isinstance(node, ast.ClassDef):
                methods = self.classes.setdefault(node.name, {})
                for item in node.body:
                    if isinstance(item, ast.FunctionDef | ast.AsyncFunctionDef):
                        d = _Def(rel, f"{node.name}.{item.name}", item, lines)
                        methods[item.name] = d
                        self.methods.setdefault(item.name, []).append(d)

    # --- the spec ---------------------------------------------------------------------------

    def handler(self, endpoint: str) -> _Def | None:
        method, path = endpoint.split(" ", 1)
        op = (self.spec.get("paths", {}).get(path) or {}).get(method.lower()) or {}
        op_id = op.get("operationId", "")
        module, _, name = op_id.rpartition(".")
        return self.modules.get(module, {}).get(name)

    # --- the call graph ---------------------------------------------------------------------

    def _callees(self, d: _Def) -> list[_Def]:
        out: list[_Def] = []
        for node in ast.walk(d.node):
            if not isinstance(node, ast.Call):
                continue
            fn = node.func
            if isinstance(fn, ast.Name):
                # A project function, or a class's methods reached through Class(...)? Keep
                # it to functions: constructors rarely hold the bug.
                out += self.functions.get(fn.id, [])
            elif isinstance(fn, ast.Attribute):
                owner = fn.value
                if isinstance(owner, ast.Name) and owner.id in self.classes:
                    hit = self.classes[owner.id].get(fn.attr)
                    out += [hit] if hit else []
                elif fn.attr in self.methods and not fn.attr.startswith("__"):
                    out += self.methods[fn.attr]  # obj.method(): any project method by name
        return out

    def path_for(self, endpoint: str) -> list[Candidate]:
        """Candidate functions for an endpoint: the handler, then what it calls (BFS)."""
        root = self.handler(endpoint)
        if root is None:
            return []
        seen = {(root.file, root.qualname)}
        queue = [(root, [root.qualname], 0)]
        out: list[Candidate] = []
        while queue and len(out) < MAX_CANDIDATES:
            d, via, depth = queue.pop(0)
            out.append(d.candidate(via))
            if depth >= MAX_DEPTH:
                continue
            for callee in self._callees(d):
                key = (callee.file, callee.qualname)
                if key not in seen:
                    seen.add(key)
                    queue.append((callee, [*via, callee.qualname], depth + 1))
        return out


# --- what a change touched -------------------------------------------------------------------

HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")


def changed_lines(diff: str) -> dict[str, set[int]]:
    """{file: new-side line numbers added or changed} from a unified diff (-U0 is fine)."""
    out: dict[str, set[int]] = {}
    current = None
    for line in diff.splitlines():
        if line.startswith("+++ "):
            name = line[4:].strip()
            current = None if name == "/dev/null" else name.removeprefix("b/")
            if current:
                out.setdefault(current, set())
            continue
        m = HUNK.match(line)
        if m and current:
            start, count = int(m.group(1)), int(m.group(2) or 1)
            # A pure deletion (count 0) still changes the function around `start`.
            out[current].update(range(start, start + max(count, 1)))
    return out


def changed_functions(diff: str, read) -> list[tuple[str, str]]:
    """(file, function) pairs whose bodies the diff changed. `read(rel)` gives the new source."""
    touched: list[tuple[str, str]] = []
    for rel, lines in changed_lines(diff).items():
        if not rel.endswith(".py"):
            continue
        try:
            tree = _parse(read(rel))
        except (SyntaxError, FileNotFoundError):
            continue
        defs = [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef | ast.AsyncFunctionDef)]
        for n in lines:
            inside = [d for d in defs if d.lineno <= n <= (d.end_lineno or d.lineno)]
            if inside:
                innermost = max(inside, key=lambda d: d.lineno)
                if (rel, innermost.name) not in touched:
                    touched.append((rel, innermost.name))
    return touched
