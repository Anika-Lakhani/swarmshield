"""End to end against the REAL VAmPI: attack, heal, approve, merge; then the release loop.

Runs when VAmPI is set up (`uv run python -m swarm setup vampi`, which CI does) and its port
is free; skipped otherwise.
"""

import socket

import pytest

from keewano.sqlite_store import SQLiteStore
from swarm.mission import MissionControl
from swarm.target import TargetRuntime, load_target


def _port_free(port: int) -> bool:
    with socket.socket() as s:
        return s.connect_ex(("127.0.0.1", port)) != 0


target = load_target("vampi")
pytestmark = [
    pytest.mark.skipif(not TargetRuntime(target).is_installed(), reason="VAmPI not set up"),
    pytest.mark.skipif(not _port_free(target.port), reason=f"port {target.port} is in use"),
]


def test_full_mission_proves_fixes_and_opens_a_pr(tmp_path):
    store = SQLiteStore(tmp_path / "events.sqlite3")
    control = MissionControl(store=store, offline=True, data_dir=tmp_path)
    try:
        m = control.run_sync("vampi")
        snap = m.snapshot()
        assert m.phase == "awaiting_approval", m.error
        verdicts = {c["scenario_id"]: c["verdict"] for c in snap["checked"]}
        assert len(verdicts) == 8
        # Upstream VAmPI has the six known bugs; the two "push" scenarios are clean.
        assert {k for k, v in verdicts.items() if v == "confirmed"} == {
            "VMP-BOLA-001", "VMP-AUTHZ-001", "VMP-MASS-001", "VMP-SQLI-001", "VMP-EXPO-001",
            "VMP-ENUM-001"}
        assert verdicts["VMP-EXPO-002"] == verdicts["VMP-EXPO-003"] == "not_reproduced"
        for fx in snap["fixes"].values():
            assert fx["stage"] == "committed", fx["reason"]
            assert fx["test_failed_before"] is True and fx["test_passed_after"] is True
            assert fx["reattack"] == "not_reproduced"
        pr = control.approve(m.id)
        assert len(pr["commits"]) == 6 and pr["branch"] == f"swarmshield/mission-{m.id}"
        assert pr["merged_by"] == "Human" and m.release.status == "fixed"
        assert (tmp_path / "prs").glob("*.md")
        events = store.query_events("vampi", run_id=m.id, limit=5000)
        agents = {(e.attrs or {}).get("agent") for e in events}
        assert {"Scout", "Breaker", "Injector", "Prober", "Sifter", "Drafter", "Reviewer",
                "Tester", "Verifier", "Human"} <= agents
    finally:
        control.shutdown()


def test_autopilot_catches_every_push_and_merges_the_fix(tmp_path):
    """Ship each scripted developer push (new bugs and quiet regressions): the swarm must
    prove the new bug, fix it, keep every earlier regression test green, and merge alone."""
    store = SQLiteStore(tmp_path / "events.sqlite3")
    control = MissionControl(store=store, offline=True, data_dir=tmp_path)
    try:
        control.set_autopilot("vampi", True)
        first = control.run_sync("vampi")
        assert first.phase == "done" and first.pr["merged_by"] == "Autopilot", first.error
        rt = control.runtime("vampi")
        for push in control.deployment("vampi").pushes:
            m = control.ship_sync("vampi")
            assert m.phase == "done", (push.id, m.error, m.hold)
            confirmed = {f.scenario.id for f in m.findings if f.result.verdict == "confirmed"}
            assert len(confirmed) == 1, (push.id, confirmed)
            (sid,) = confirmed
            scenario = next(s for s in m.target.scenarios if s.id == sid)
            # Diff-aware: the scenario guarding the code the push touched was the culprit.
            assert (scenario.fix.file, scenario.fix.function) == (push.file, push.function)
            assert m.release.status == "fixed" and m.release.merged_by == "Autopilot"
            assert m.healers.fixes[sid].earlier_tests >= 5
            assert rt.branch() == rt.MAIN
        releases = control.state("vampi")["releases"]
        assert [r["status"] for r in releases] == ["fixed"] * (1 + 4)
        # The deployed app now carries every fix and every push, and nothing is exploitable.
        final = control.run_sync("vampi")
        assert final.phase == "done" and not final.findings, final.error
    finally:
        control.shutdown()
