"""One mission: start the target -> recon -> attack swarm -> healer team -> approval -> PR.

The healers work on a sandbox branch (`swarmshield/mission-<id>`) in the target's worktree.
Nothing becomes a pull request until a human approves; approving writes the PR (branch,
commits, description) locally under `.data/prs/`. Opening it on GitHub is a later stage.
"""

import os
import secrets
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from contracts.labels import Verdict
from keewano.sqlite_store import SQLiteStore
from keewano.storage import EventStore
from swarm.attack import AttackSwarm, Finding
from swarm.client import Budget
from swarm.heal import Drafter, GeminiDrafter, HealerTeam, ReferenceDrafter
from swarm.log import SwarmLog
from swarm.target import Target, TargetRuntime, load_target

DATA_DIR = Path(".data")
HEALERS = [
    {"name": "Drafter", "role": "writes the fix"},
    {"name": "Reviewer", "role": "checks the code rules"},
    {"name": "Tester", "role": "turns the proof into a test"},
    {"name": "Verifier", "role": "re-attacks, then commits"},
]


def default_store(path: Path = DATA_DIR / "swarm-events.sqlite3") -> SQLiteStore:
    return SQLiteStore(path)


def pick_drafter(target: Target, offline: bool) -> Drafter:
    if not offline and os.environ.get("GEMINI_API_KEY"):
        try:
            return GeminiDrafter()
        except Exception:  # noqa: BLE001 (fall back to the reference fixes)
            pass
    return ReferenceDrafter(target.id)


@dataclass
class Mission:
    id: str
    target: Target
    phase: str = "starting"  # starting recon attacking healing awaiting_approval done failed
    error: str = ""
    log: SwarmLog | None = None
    swarm: AttackSwarm | None = None
    healers: HealerTeam | None = None
    findings: list[Finding] = field(default_factory=list)
    timings: dict[str, float] = field(default_factory=dict)
    pr: dict[str, Any] | None = None
    drafter: str = ""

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
            "findings": [f.to_dict() for f in self._findings()],
            "checked": [{"scenario_id": k, "title": f.scenario.title, "verdict":
                         f.result.verdict.value, "summary": f.result.summary}
                        for k, f in results.items()],
            "fixes": {k: v.to_dict() for k, v in (healers.fixes if healers else {}).items()},
            "pr": self.pr,
            "feed": log.feed(since) if log else [],
        }


class MissionControl:
    """Runs one mission at a time in a background thread."""

    def __init__(self, store: EventStore | None = None, pace: float = 0.0,
                 offline: bool = False, data_dir: Path = DATA_DIR):
        self.store = store or default_store()
        self.pace = pace
        self.offline = offline
        self.data_dir = data_dir
        self.missions: dict[str, Mission] = {}
        self.runtimes: dict[str, TargetRuntime] = {}
        self._lock = threading.Lock()
        self._active: str | None = None

    def runtime(self, target_id: str) -> TargetRuntime:
        if target_id not in self.runtimes:
            self.runtimes[target_id] = TargetRuntime(load_target(target_id))
        return self.runtimes[target_id]

    def start(self, target_id: str) -> Mission:
        with self._lock:
            active = self.missions.get(self._active or "")
            if active and active.phase in ("starting", "recon", "attacking", "healing"):
                raise RuntimeError(f"mission {active.id} is still running")
            runtime = self.runtime(target_id)
            mission = Mission(f"m-{secrets.token_hex(3)}", runtime.target)
            self.missions[mission.id] = mission
            self._active = mission.id
        threading.Thread(target=self._run, args=(mission, runtime), daemon=True).start()
        return mission

    def run_sync(self, target_id: str) -> Mission:
        runtime = self.runtime(target_id)
        mission = Mission(f"m-{secrets.token_hex(3)}", runtime.target)
        self.missions[mission.id] = mission
        self._run(mission, runtime)
        return mission

    def _run(self, m: Mission, rt: TargetRuntime) -> None:
        try:
            t = m.target
            rt.prepare_branch(f"swarmshield/mission-{m.id}")
            rt.restart()
            self.store.setup((t.id,))
            m.log = SwarmLog(self.store, t.id, m.id, rt.revision())
            budget = Budget(t.budget.max_requests, t.budget.max_seconds)
            m.swarm = AttackSwarm(t, m.log, budget, rt.upstream / t.openapi_path,
                                  pace=self.pace)
            m.phase = "recon"
            scenarios = m.swarm.recon()
            m.phase = "attacking"
            m.swarm.attack(scenarios)
            m.findings = sorted(m.swarm.board.findings, key=lambda f: f.at)
            m.timings["attack_done"] = m.log.elapsed()
            if m.findings:
                m.timings["first_finding"] = m.findings[0].at
            confirmed = [f for f in m.findings if f.result.verdict == Verdict.CONFIRMED]
            if not confirmed:
                m.phase = "done"
                return
            m.phase = "healing"
            drafter = pick_drafter(t, self.offline)
            m.drafter = drafter.label
            m.healers = HealerTeam(rt, m.swarm, m.log, drafter)
            m.healers.heal(confirmed)
            m.timings["healed"] = m.log.elapsed()
            committed = [f for f in m.healers.fixes.values() if f.stage == "committed"]
            m.phase = "awaiting_approval" if committed else "done"
        except Exception as e:  # noqa: BLE001 (surface any failure in the UI)
            m.phase, m.error = "failed", f"{type(e).__name__}: {e}"

    def approve(self, mission_id: str) -> dict[str, Any]:
        """The human gate: turn the verified sandbox branch into a (local) pull request."""
        m = self.missions[mission_id]
        if m.phase != "awaiting_approval" or not m.healers or not m.log:
            raise RuntimeError("nothing is waiting for approval")
        rt = self.runtime(m.target.id)
        committed = [f for f in m.healers.fixes.values() if f.stage == "committed"]
        number = len(list((self.data_dir / "prs").glob("*.md"))) + 1
        body = self._pr_body(m, committed)
        path = self.data_dir / "prs" / f"{m.target.id}-{number:03d}-{m.id}.md"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body)
        m.pr = {
            "number": number,
            "title": f"Fix {len(committed)} proven vulnerabilities found by SwarmShield",
            "branch": rt.branch(),
            "base": m.target.pinned_commit[:7],
            "commits": rt.log_since_pinned(),
            "stat": rt.diff_since_pinned(stat=True),
            "diff": rt.diff_since_pinned(),
            "body": body,
            "file": str(path),
            "approved_at": m.log.elapsed(),
        }
        m.log.heal("Human", "approve", "PR", f"Approved {len(committed)} fixes; PR #{number}",
                   True, {"branch": m.pr["branch"]})
        m.phase = "done"
        return m.pr

    def _pr_body(self, m: Mission, committed: list) -> str:
        lines = [
            f"# Fix {len(committed)} proven vulnerabilities found by SwarmShield", "",
            f"Target: {m.target.name} ({m.target.upstream}) at `{m.target.pinned_commit[:7]}`",
            "", "Every fix below was proven exploitable with real requests, drafted, reviewed, "
            "covered by a new regression test that failed before the fix, and re-attacked "
            "after it.", "",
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
