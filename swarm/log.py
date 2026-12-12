"""The swarm's shared log: every agent action as an event in the event store.

Each request an agent sends becomes a `swarm.probe` event with the full request/response
stored as write-once evidence; each verdict a `swarm.verdict`; each finding shared between
agents an `intel.share`; each healer step a `heal.*` event. Every event names the agent that
produced it (`tool` = "swarmshield/<agent>", `attrs.agent`), so the log answers "who did
what, and what did they see" for attackers and healers alike.

The store is the same EventStore interface the rest of SwarmShield writes to (SQLite
locally, Keewano behind the same interface). Tenant = the target id, so a mission can
never read or write another tenant's events.

A small in-memory feed mirrors the log for the live UI.
"""

import threading
import time
from datetime import UTC, datetime
from typing import Any

from contracts.events import Actor, Event, EventType, PolicyOutcome, make_evidence_ref, new_event_id
from contracts.labels import Verdict
from keewano.storage import Artifact, EventStore


def now() -> datetime:
    return datetime.now(UTC)


class SwarmLog:
    def __init__(self, store: EventStore, tenant: str, run_id: str, code_revision: str):
        self.store = store
        self.tenant = tenant
        self.run_id = run_id
        self.code_revision = code_revision
        self.started = time.monotonic()
        self._feed: list[dict[str, Any]] = []
        self._lock = threading.Lock()
        self.event_count = 0

    # --- the live feed -------------------------------------------------------------------

    def elapsed(self) -> float:
        return round(time.monotonic() - self.started, 2)

    def push(self, kind: str, agent: str, text: str, **extra: Any) -> None:
        with self._lock:
            self._feed.append(
                {"seq": len(self._feed), "t": self.elapsed(), "kind": kind, "agent": agent,
                 "text": text, **extra}
            )

    def feed(self, since: int = 0) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._feed[since:])

    # --- events --------------------------------------------------------------------------

    def _write(self, event: Event) -> None:
        self.store.write_event(event)
        with self._lock:
            self.event_count += 1

    def _event(
        self,
        agent: str,
        event_type: str,
        target: str,
        action: str,
        *,
        scenario_id: str | None = None,
        verdict: Verdict | None = None,
        attrs: dict[str, Any] | None = None,
        evidence: bool = False,
        outcome: PolicyOutcome = PolicyOutcome.ALLOW,
    ) -> Event:
        event_id = new_event_id()
        event = Event(
            event_id=event_id,
            customer_id=self.tenant,
            ts=now(),
            run_id=self.run_id,
            actor=Actor.SWARM_AGENT,
            tool=f"swarmshield/{agent}",
            event_type=event_type,
            target=target,
            action=action,
            policy_outcome=outcome,
            code_revision=self.code_revision,
            simulated=True,
            evidence_ref=make_evidence_ref(self.tenant, self.run_id, event_id)
            if evidence or event_type.startswith("swarm.")
            else None,
            scenario_id=scenario_id,
            verdict=verdict,
            attrs={"agent": agent, **(attrs or {})},
        )
        self._write(event)
        return event

    def probe(
        self,
        agent: str,
        scenario_id: str,
        method: str,
        path: str,
        status: int,
        note: str,
        request: dict[str, Any],
        response: dict[str, Any],
    ) -> str:
        """One request an agent sent. Returns the evidence ref of the stored exchange."""
        event = self._event(
            agent, EventType.SWARM_PROBE, path, method, scenario_id=scenario_id,
            attrs={"status": status, "note": note},
        )
        assert event.evidence_ref
        self.store.put_artifact(
            event.evidence_ref,
            Artifact(request=request, response=response, code_revision=self.code_revision),
        )
        self.push("request", agent, f"{method} {path} → {status}", note=note,
                  scenario_id=scenario_id, status=status)
        return event.evidence_ref

    def plan(self, agent: str, text: str, attrs: dict[str, Any]) -> None:
        self._event(agent, EventType.SWARM_PLAN, "plan", "assign", attrs=attrs)
        self.push("plan", agent, text)

    def verdict(
        self, agent: str, scenario_id: str, endpoint: str, verdict: Verdict, summary: str,
        attrs: dict[str, Any],
    ) -> None:
        self._event(
            agent, EventType.SWARM_VERDICT, endpoint, "verdict", scenario_id=scenario_id,
            verdict=verdict, attrs={"summary": summary, **attrs},
            outcome=PolicyOutcome.FLAG if verdict == Verdict.CONFIRMED else PolicyOutcome.ALLOW,
        )
        self.push("verdict", agent, summary, scenario_id=scenario_id, verdict=verdict.value)

    def share(self, agent: str, text: str, attrs: dict[str, Any]) -> None:
        """A fact one agent posts for the others (accounts, endpoints, findings)."""
        self._event(agent, "intel.share", "blackboard", "share", attrs={"text": text, **attrs})
        self.push("intel", agent, text)

    def heal(
        self, agent: str, step: str, scenario_id: str, text: str, ok: bool,
        attrs: dict[str, Any] | None = None,
    ) -> None:
        self._event(
            agent, f"heal.{step}", scenario_id, step, scenario_id=scenario_id,
            attrs={"ok": ok, "text": text, **(attrs or {})},
            outcome=PolicyOutcome.ALLOW if ok else PolicyOutcome.DENY,
        )
        self.push("heal", agent, text, scenario_id=scenario_id, step=step, ok=ok)

    def note(self, agent: str, text: str) -> None:
        self.push("note", agent, text)
