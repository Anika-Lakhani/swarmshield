"""End to end against the REAL VAmPI: attack, heal, approve, PR.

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
        assert {c["verdict"] for c in snap["checked"]} == {"confirmed"}
        assert len(snap["checked"]) == 6
        for fx in snap["fixes"].values():
            assert fx["stage"] == "committed", fx["reason"]
            assert fx["test_failed_before"] is True and fx["test_passed_after"] is True
            assert fx["reattack"] == "not_reproduced"
        pr = control.approve(m.id)
        assert len(pr["commits"]) == 6 and pr["branch"] == f"swarmshield/mission-{m.id}"
        assert (tmp_path / "prs").glob("*.md")
        events = store.query_events("vampi", run_id=m.id, limit=5000)
        agents = {(e.attrs or {}).get("agent") for e in events}
        assert {"Scout", "Breaker", "Injector", "Prober", "Sifter", "Drafter", "Reviewer",
                "Tester", "Verifier", "Human"} <= agents
    finally:
        control.shutdown()
