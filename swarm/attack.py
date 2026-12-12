"""The attack swarm: a recon agent, then specialist attackers working in parallel.

- Scout (recon) reads the target's OpenAPI spec, maps the endpoints and the existing data,
  and posts what it learned to the blackboard.
- The orchestrator assigns each scenario whose endpoint Scout actually found to the
  specialist that owns it, then runs the specialists side by side.
- Each specialist works its queue, posts every proven finding to the blackboard (other agents
  see it immediately), and logs every request and verdict under its own name.

The orchestrator, not the agents, owns the guardrails: the shared request budget, the time
budget, and the rule that agents only run scenarios assigned to them.
"""

import threading
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx
import yaml

from contracts.labels import Verdict
from swarm.checks import CheckResult, run_check
from swarm.client import AgentClient, Budget, CheckAborted
from swarm.log import SwarmLog
from swarm.target import Target, TargetScenario


@dataclass(frozen=True)
class AgentSpec:
    name: str
    role: str
    focus: str


ATTACKERS = {
    "scout": AgentSpec("Scout", "recon", "maps the API from its OpenAPI spec"),
    "breaker": AgentSpec("Breaker", "access control", "tries to reach other users' data"),
    "injector": AgentSpec("Injector", "injection", "feeds input that might run as code"),
    "prober": AgentSpec("Prober", "authentication", "pokes at sign-up and login"),
    "sifter": AgentSpec("Sifter", "data exposure", "looks for secrets in responses"),
}


@dataclass
class Finding:
    scenario: TargetScenario
    agent: str
    result: CheckResult
    at: float

    def to_dict(self) -> dict[str, Any]:
        s = self.scenario
        return {
            "scenario_id": s.id, "title": s.title, "severity": s.severity,
            "owasp": s.owasp, "invariant": s.invariant, "endpoint": s.endpoint,
            "agent": self.agent, "verdict": self.result.verdict.value,
            "summary": self.result.summary, "chain": self.result.chain,
            "decisive": self.result.decisive, "steps": self.result.steps, "at": self.at,
            "fix": s.fix.model_dump(),
        }


@dataclass
class Blackboard:
    """Facts the agents share. Every post is also an `intel.share` event in the log."""

    log: SwarmLog
    facts: dict[str, Any] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def post(self, agent: str, key: str, value: Any, text: str) -> None:
        with self._lock:
            self.facts[key] = value
        self.log.share(agent, text, {"key": key})

    def add_finding(self, finding: Finding) -> None:
        with self._lock:
            self.findings.append(finding)
        s = finding.scenario
        self.log.share(finding.agent, f"Proven: {s.title}",
                       {"key": "finding", "scenario_id": s.id, "severity": s.severity})


@dataclass
class AgentState:
    spec: AgentSpec
    status: str = "idle"  # idle | working | done
    current: str = ""
    assigned: list[str] = field(default_factory=list)
    requests: int = 0
    proven: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {"name": self.spec.name, "role": self.spec.role, "focus": self.spec.focus,
                "status": self.status, "current": self.current, "assigned": self.assigned,
                "requests": self.requests, "proven": self.proven}


def spec_endpoints(spec_path: Path) -> set[str]:
    spec = yaml.safe_load(spec_path.read_text())
    return {f"{m.upper()} {p}" for p, ops in spec.get("paths", {}).items() for m in ops}


class AttackSwarm:
    def __init__(
        self,
        target: Target,
        log: SwarmLog,
        budget: Budget,
        spec_path: Path,
        http_factory: Callable[[], httpx.Client] | None = None,
        pace: float = 0.0,
        on_change: Callable[[], None] = lambda: None,
    ):
        self.target = target
        self.log = log
        self.budget = budget
        self.spec_path = spec_path
        self.http_factory = http_factory
        self.pace = pace
        self.on_change = on_change
        self.board = Blackboard(log)
        self.agents = {k: AgentState(v) for k, v in ATTACKERS.items()}
        self.results: dict[str, Finding] = {}

    def client(self, agent: str, scenario_id: str) -> AgentClient:
        http = self.http_factory() if self.http_factory else None
        return AgentClient(self.target, self.log, self.budget, agent, scenario_id, http=http,
                           pace=self.pace)

    # --- recon ---------------------------------------------------------------------------

    def recon(self, touched: set[tuple[str, str]] = frozenset()) -> list[TargetScenario]:
        """Map the API and assign scenarios. `touched` = (file, function) pairs a code change
        modified: scenarios whose code it touched go first in their specialist's queue."""
        scout = self.agents["scout"]
        scout.status, scout.current = "working", "reading the OpenAPI spec"
        self.on_change()
        endpoints = spec_endpoints(self.spec_path)
        self.board.post("Scout", "endpoints", sorted(endpoints),
                        f"Mapped {len(endpoints)} endpoints from the OpenAPI spec")
        c = self.client("Scout", "RECON")
        try:
            users = c.call("GET", "/users/v1", note="list the public user directory")
            n = len(users.json().get("users", []))
            self.board.post("Scout", "existing_users", n,
                            f"Found {n} existing users (left untouched)")
            books = c.call("GET", "/books/v1", note="list public book titles")
            nb = len(books.json().get("Books", []))
            self.board.post("Scout", "existing_books", nb,
                            f"Found {nb} books whose titles are public")
        except CheckAborted as e:
            self.log.note("Scout", f"recon cut short: {e}")
        scout.requests = len(c.steps)
        in_scope = [s for s in self.target.scenarios if s.endpoint in endpoints]
        hot = [s for s in in_scope if (s.fix.file, s.fix.function) in touched]
        in_scope = hot + [s for s in in_scope if s not in hot]
        for s in hot:
            self.log.plan("Orchestrator",
                          f"The change touched {s.fix.file}:{s.fix.function}() → {s.id} first",
                          {"priority": s.id})
        for s in self.target.scenarios:
            if s not in in_scope:
                self.log.note("Scout", f"{s.endpoint} not in the spec; skipping {s.id}")
        for s in in_scope:
            self.agents[s.agent].assigned.append(s.id)
        plan = {k: a.assigned for k, a in self.agents.items() if a.assigned}
        self.log.plan("Orchestrator",
                      f"Assigned {len(in_scope)} scenarios to {len(plan)} specialists",
                      {"assignments": plan})
        scout.status, scout.current = "done", f"{len(endpoints)} endpoints mapped"
        self.on_change()
        return in_scope

    # --- the attack ----------------------------------------------------------------------

    def _work(self, key: str, scenarios: list[TargetScenario]) -> None:
        state = self.agents[key]
        name = state.spec.name
        state.status = "working"
        for s in scenarios:
            state.current = s.title
            self.on_change()
            c = self.client(name, s.id)
            result = run_check(c, s)
            state.requests += len(result.steps)
            finding = Finding(s, name, result, self.log.elapsed())
            self.results[s.id] = finding
            self.log.verdict(name, s.id, s.endpoint, result.verdict, result.summary,
                             {"chain": result.chain, "decisive": result.decisive})
            if result.verdict == Verdict.CONFIRMED:
                state.proven += 1
                self.board.add_finding(finding)
            for k, v in result.facts.items():
                self.board.post(name, k, v, f"Shared: {k.replace('_', ' ')}")
            self.on_change()
        state.status, state.current = "done", f"{state.proven} proven"
        self.on_change()

    def attack(self, scenarios: list[TargetScenario]) -> dict[str, Finding]:
        queues: dict[str, list[TargetScenario]] = {}
        for s in scenarios:
            queues.setdefault(s.agent, []).append(s)
        with ThreadPoolExecutor(max_workers=max(1, len(queues))) as pool:
            for f in [pool.submit(self._work, k, q) for k, q in queues.items()]:
                f.result()
        return self.results

    def run(self) -> dict[str, Finding]:
        return self.attack(self.recon())

    def rerun(self, scenario: TargetScenario, agent: str = "Verifier") -> CheckResult:
        """Re-attack one scenario with fresh accounts (the verifier uses this)."""
        return run_check(self.client(agent, scenario.id), scenario)
