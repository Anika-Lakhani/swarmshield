"""Targets: what to attack (target.yaml) and how to run it locally (TargetRuntime).

A target is a third-party app the swarm did not write. It lives in `targets/<id>/`:

    target.yaml   checked in: where it comes from, how to reach it, scenarios, fix locations
    serve.py      checked in: starts the app on 127.0.0.1 with its debugger off
    upstream/     gitignored: a clone pinned to `pinned_commit`
    work/         gitignored: a git worktree the healers patch, one branch per mission
    .venv/        gitignored: the target's own virtualenv

SAFETY: the target only ever runs on localhost (`port` on 127.0.0.1), and the base URL is
checked before any agent sends a request.
"""

import subprocess
import time
from pathlib import Path
from typing import Literal

import httpx
import yaml
from pydantic import BaseModel, ConfigDict, Field

from attack.engine.checks import is_local

TARGETS_DIR = Path(__file__).resolve().parent.parent / "targets"

Severity = Literal["low", "medium", "high", "critical"]
CheckKind = Literal[
    "bola_object_read",
    "password_change_other",
    "mass_assignment_admin",
    "sqli_path_boolean",
    "sensitive_field_exposure",
    "login_enumeration",
    "canary_in_listing",
]


class TargetError(RuntimeError):
    pass


class FixLocation(BaseModel):
    model_config = ConfigDict(extra="forbid")

    file: str
    function: str


class TargetScenario(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(pattern=r"^[A-Z]+-[A-Z]+-\d{3}$")
    title: str
    weakness_class: str
    owasp: str
    severity: Severity
    invariant: str
    agent: str  # which specialist attacker owns it
    endpoint: str  # "METHOD /path" as listed in the OpenAPI spec
    check: CheckKind
    params: dict[str, str] = {}
    fix: FixLocation


class Accounts(BaseModel):
    model_config = ConfigDict(extra="forbid")

    register_path: str
    login_path: str
    me_path: str
    token_field: str


class Budget(BaseModel):
    model_config = ConfigDict(extra="forbid")

    max_requests: int = Field(default=400, ge=1, le=2000)
    max_seconds: int = Field(default=180, ge=5, le=900)
    requests_per_check: int = Field(default=16, ge=1, le=40)


class Target(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(pattern=r"^[a-z0-9][a-z0-9-]*$")
    name: str
    description: str
    author: str
    upstream: str
    license: str
    pinned_commit: str
    python: str
    port: int
    health_path: str = "/"
    openapi_path: str
    reset_note: str = ""
    allowed_verbs: list[str]
    out_of_scope: list[str] = []  # paths no agent may request (e.g. a database reset)
    accounts: Accounts
    budget: Budget = Budget()
    scenarios: list[TargetScenario]

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def scenario(self, scenario_id: str) -> TargetScenario:
        for s in self.scenarios:
            if s.id == scenario_id:
                return s
        raise KeyError(scenario_id)


def load_target(target_id: str, targets_dir: Path = TARGETS_DIR) -> Target:
    path = targets_dir / target_id / "target.yaml"
    if not path.exists():
        raise TargetError(f"no target file at {path}")
    target = Target(**yaml.safe_load(path.read_text()))
    if not is_local(target.base_url):
        raise TargetError("targets must run on localhost")
    ids = [s.id for s in target.scenarios]
    if len(ids) != len(set(ids)):
        raise TargetError("duplicate scenario ids")
    return target


class Push(BaseModel):
    """A simulated developer change: replace one function and commit it to main."""

    model_config = ConfigDict(extra="forbid")

    id: str
    title: str
    author: str
    file: str
    function: str
    code: str


def load_pushes(target_id: str, targets_dir: Path = TARGETS_DIR) -> list[Push]:
    path = targets_dir / target_id / "pushes.yaml"
    return [Push(**row) for row in yaml.safe_load(path.read_text()) or []] if path.exists() else []


def list_targets(targets_dir: Path = TARGETS_DIR) -> list[str]:
    return sorted(p.parent.name for p in targets_dir.glob("*/target.yaml"))


def _git(*args: str, cwd: Path) -> str:
    out = subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True)
    if out.returncode != 0:
        raise TargetError(f"git {' '.join(args)} failed: {out.stderr.strip()[:300]}")
    return out.stdout.strip()


class TargetRuntime:
    """Clone, install, start, stop and patch one target on this machine."""

    def __init__(self, target: Target, targets_dir: Path = TARGETS_DIR):
        self.target = target
        self.root = targets_dir / target.id
        self.upstream = self.root / "upstream"
        self.work = self.root / "work"
        self.venv_python = self.root / ".venv" / "bin" / "python"
        self.log_path = self.root / "server.log"
        self._proc: subprocess.Popen | None = None

    # --- setup -------------------------------------------------------------------------

    def is_installed(self) -> bool:
        return (self.upstream / ".git").exists() and self.venv_python.exists()

    def setup(self) -> None:
        """Clone the pinned commit and install its requirements into its own virtualenv."""
        t = self.target
        if not (self.upstream / ".git").exists():
            subprocess.run(["git", "clone", "-q", t.upstream, str(self.upstream)], check=True)
        _git("fetch", "-q", "origin", cwd=self.upstream)
        _git("checkout", "-q", "--detach", t.pinned_commit, cwd=self.upstream)
        if not self.venv_python.exists():
            subprocess.run(
                ["uv", "venv", "-q", "--python", t.python, str(self.root / ".venv")], check=True
            )
        subprocess.run(
            ["uv", "pip", "install", "-q", "--python", str(self.venv_python),
             "-r", str(self.upstream / "requirements.txt")],
            check=True,
        )

    # --- the patchable checkout ----------------------------------------------------------
    #
    # `swarmshield/main` is what's "deployed": upstream plus every merged fix and every
    # (simulated) developer push. Each mission branches from it; approved fixes merge back.

    MAIN = "swarmshield/main"

    def _ensure_worktree(self) -> None:
        if not self.is_installed():
            raise TargetError(
                f"{self.target.name} is not set up. Run: uv run python -m swarm setup "
                f"{self.target.id}"
            )
        if not (self.work / ".git").exists():
            _git("worktree", "prune", cwd=self.upstream)
            _git("worktree", "add", "-q", "-B", self.MAIN, str(self.work),
                 self.target.pinned_commit, cwd=self.upstream)
        _git("config", "user.name", "SwarmShield healer team", cwd=self.work)
        _git("config", "user.email", "healers@swarmshield.localhost", cwd=self.work)

    def reset_main(self) -> None:
        """Back to the pinned upstream commit: no fixes, no pushes."""
        self._ensure_worktree()
        _git("checkout", "-q", "-f", "-B", self.MAIN, self.target.pinned_commit, cwd=self.work)
        _git("clean", "-fdq", cwd=self.work)

    def branch_from_main(self, branch: str) -> None:
        self._ensure_worktree()
        _git("checkout", "-q", "-f", "-B", branch, self.MAIN, cwd=self.work)
        _git("clean", "-fdq", cwd=self.work)

    def checkout_main(self) -> None:
        self._ensure_worktree()
        _git("checkout", "-q", "-f", self.MAIN, cwd=self.work)
        _git("clean", "-fdq", cwd=self.work)

    def merge_into_main(self, branch: str) -> None:
        self.checkout_main()
        _git("merge", "-q", "--ff-only", branch, cwd=self.work)

    def developer_commit(self, rel: str, text: str, message: str, author: str) -> str:
        """A (simulated) developer pushes straight to main."""
        self.checkout_main()
        self.write(rel, text)
        _git("add", "--", rel, cwd=self.work)
        _git("commit", "-q", f"--author={author}", "-m", message, cwd=self.work)
        return self.head()

    def head(self, ref: str = "HEAD") -> str:
        return _git("rev-parse", "--short", ref, cwd=self.work)

    def revision(self) -> str:
        dirty = _git("status", "--porcelain", cwd=self.work)
        return f"{self.target.id}-{self.head()}{'-dirty' if dirty else ''}"

    def read(self, rel: str) -> str:
        return (self.work / rel).read_text()

    def write(self, rel: str, text: str) -> None:
        path = self.work / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)

    def discard(self, *rels: str) -> None:
        for rel in rels:
            if _git("ls-files", rel, cwd=self.work):
                _git("checkout", "-q", "--", rel, cwd=self.work)
            else:
                (self.work / rel).unlink(missing_ok=True)

    def commit(self, rels: list[str], message: str) -> str:
        _git("add", "--", *rels, cwd=self.work)
        _git("commit", "-q", "-m", message, cwd=self.work)
        return self.head()

    def diff(self, base: str, head: str = "HEAD", stat: bool = False) -> str:
        return _git("diff", "--stat" if stat else "--patch", base, head, cwd=self.work)

    def log(self, base: str, head: str = "HEAD") -> list[str]:
        out = _git("log", "--format=%h %s", f"{base}..{head}", cwd=self.work)
        return [line for line in out.splitlines() if line]

    def branch(self) -> str:
        return _git("rev-parse", "--abbrev-ref", "HEAD", cwd=self.work)

    def regression_tests(self) -> list[str]:
        return sorted(str(p.relative_to(self.work))
                      for p in (self.work / "tests" / "swarmshield").glob("test_*.py"))

    # --- the server ----------------------------------------------------------------------

    def healthy(self) -> bool:
        try:
            r = httpx.get(self.target.base_url + self.target.health_path, timeout=0.5)
            return r.status_code < 500
        except httpx.HTTPError:
            return False

    def start(self, timeout: float = 20.0) -> None:
        if self._proc and self._proc.poll() is None:
            return
        if self.healthy():
            raise TargetError(
                f"port {self.target.port} is already in use; stop whatever is running there"
            )
        log = self.log_path.open("ab")
        self._proc = subprocess.Popen(
            [str(self.venv_python), str(self.root / "serve.py"), str(self.work),
             str(self.target.port)],
            stdout=log, stderr=subprocess.STDOUT, cwd=self.root,
        )
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self._proc.poll() is not None:
                raise TargetError(f"{self.target.name} exited on start; see {self.log_path}")
            if self.healthy():
                return
            time.sleep(0.1)
        self.stop()
        raise TargetError(f"{self.target.name} did not come up within {timeout:.0f}s")

    def stop(self) -> None:
        if self._proc and self._proc.poll() is None:
            self._proc.terminate()
            try:
                self._proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self._proc.kill()
                self._proc.wait()
        self._proc = None

    def restart(self) -> None:
        self.stop()
        deadline = time.monotonic() + 5
        while self.healthy() and time.monotonic() < deadline:
            time.sleep(0.05)
        self.start()

    def run_python(self, args: list[str], timeout: float = 60.0) -> subprocess.CompletedProcess:
        """Run the target's own Python (for the generated regression tests) in the worktree."""
        return subprocess.run(
            [str(self.venv_python), *args], cwd=self.work, capture_output=True, text=True,
            timeout=timeout,
        )


