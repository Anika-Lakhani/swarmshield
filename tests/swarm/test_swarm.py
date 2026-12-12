"""Unit tests for the swarm engine: target file, guarded client, checks, swarm, healers."""

import ast

import httpx
import pytest
from fastapi.testclient import TestClient

from attack.remediate.patch import Edit, PatchProposal, PatchRejected
from contracts.labels import Verdict
from keewano.sqlite_store import SQLiteStore
from swarm.attack import AttackSwarm
from swarm.checks import run_check
from swarm.client import AgentClient, Budget, BudgetExceeded, CheckAborted, redact
from swarm.fixes import REFERENCE_FIXES
from swarm.heal import Draft, locate, replace_function, review
from swarm.log import SwarmLog
from swarm.regression import write_test
from swarm.target import TARGETS_DIR, load_pushes, load_target
from tests.swarm.fake_api import fake_api

ALL = frozenset(s.id for s in load_target("vampi").scenarios)


@pytest.fixture
def target():
    return load_target("vampi")


@pytest.fixture
def log(tmp_path):
    store = SQLiteStore(tmp_path / "events.sqlite3")
    store.setup(("vampi",))
    return SwarmLog(store, "vampi", "run-1", "vampi-test")


def client(target, log, scenario_id, app, budget=None):
    return AgentClient(target, log, budget or Budget(500, 60), "Tester", scenario_id,
                       http=TestClient(app))


# --- target file -----------------------------------------------------------------------


def test_target_file_is_valid_and_local(target):
    assert target.base_url.startswith("http://127.0.0.1:")
    assert len(target.scenarios) == 8
    assert "/createdb" in target.out_of_scope
    assert {s.id for s in target.scenarios} == set(REFERENCE_FIXES["vampi"])


def test_every_scenario_endpoint_is_in_the_pinned_spec(target):
    spec = TARGETS_DIR / "vampi" / "upstream" / target.openapi_path
    if not spec.exists():
        pytest.skip("VAmPI is not set up (uv run python -m swarm setup vampi)")
    from swarm.attack import spec_endpoints

    assert {s.endpoint for s in target.scenarios} <= spec_endpoints(spec)


# --- guarded client ----------------------------------------------------------------------


def test_redact_hides_secrets_everywhere():
    out = redact({"users": [{"username": "a", "password": "p"}], "auth_token": "t"})
    assert out == {"users": [{"username": "a", "password": "•••"}], "auth_token": "•••"}


def test_client_enforces_scope_verbs_and_budget(target, log):
    c = client(target, log, "VMP-SQLI-001", fake_api())
    with pytest.raises(CheckAborted, match="out of scope"):
        c.call("GET", "/createdb")
    with pytest.raises(CheckAborted, match="not allowed"):
        c.call("PATCH", "/users/v1")
    tight = client(target, log, "VMP-SQLI-001", fake_api(), budget=Budget(1, 60))
    tight.call("GET", "/users/v1")
    with pytest.raises(BudgetExceeded):
        tight.call("GET", "/users/v1")


def test_every_request_is_an_event_with_its_agent_and_evidence(target, log):
    c = client(target, log, "VMP-SQLI-001", fake_api())
    c.call("GET", "/users/v1", note="list")
    events = log.store.query_events("vampi", run_id="run-1")
    assert len(events) == 1
    e = events[0]
    assert e.event_type == "swarm.probe" and e.tool == "swarmshield/Tester"
    assert e.attrs["agent"] == "Tester" and e.evidence_ref
    assert log.store.get_artifact("vampi", e.evidence_ref).response["status"] == 200


def test_client_refuses_non_local_targets(target, log, monkeypatch):
    monkeypatch.setattr(type(target), "base_url", property(lambda self: "http://example.com"))
    with pytest.raises(CheckAborted, match="non-local"):
        AgentClient(target, log, Budget(5, 5), "x", "y", http=httpx.Client())


# --- checks: vulnerable -> confirmed, fixed -> not reproduced ------------------------------


@pytest.mark.parametrize("scenario_id", sorted(ALL))
def test_check_confirms_the_vulnerable_behaviour(target, log, scenario_id):
    s = target.scenario(scenario_id)
    result = run_check(client(target, log, scenario_id, fake_api()), s)
    assert result.verdict == Verdict.CONFIRMED, result.summary
    assert result.chain and result.decisive is not None
    assert all(st["evidence_ref"].startswith("ev://vampi/run-1/") for st in result.steps)


@pytest.mark.parametrize("scenario_id", sorted(ALL))
def test_check_clears_the_fixed_behaviour(target, log, scenario_id):
    s = target.scenario(scenario_id)
    result = run_check(client(target, log, scenario_id, fake_api(safe=frozenset({scenario_id}))), s)
    assert result.verdict == Verdict.NOT_REPRODUCED, result.summary


def test_checks_never_store_secrets(target, log):
    s = target.scenario("VMP-EXPO-001")
    result = run_check(client(target, log, s.id, fake_api()), s)
    assert "pass1" not in str(result.steps)


# --- the attack swarm ------------------------------------------------------------------------


def test_swarm_runs_specialists_and_shares_findings(target, log, tmp_path):
    app = fake_api()
    spec = tmp_path / "spec.yml"
    spec.write_text("paths:\n" + "".join(
        f"  {s.endpoint.split(' ', 1)[1]}:\n    {s.endpoint.split()[0].lower()}: {{}}\n"
        for s in target.scenarios))
    swarm = AttackSwarm(target, log, Budget(500, 60), spec, http_factory=lambda: TestClient(app))
    results = swarm.run()
    assert {k for k, f in results.items() if f.result.verdict == Verdict.CONFIRMED} == ALL
    by_agent = {f.agent for f in results.values()}
    assert by_agent == {"Breaker", "Injector", "Prober", "Sifter"}
    types = {e.event_type for e in log.store.query_events("vampi", run_id="run-1", limit=2000)}
    assert {"swarm.probe", "swarm.verdict", "swarm.plan", "intel.share"} <= types


# --- healers ---------------------------------------------------------------------------------

SOURCE = '''from app import vuln


def get_by_title(book_title):
    if vuln:
        return "anyone's book"
    return "your book"


class User:
    def json_debug(self):
        return {"password": self.password}
'''


def draft(old: str, new: str) -> Draft:
    return Draft(PatchProposal(edits=[Edit(old=old, new=new)], rationale="t"), "test",
                 "books.py", "get_by_title", "test")


def test_locate_finds_functions_and_methods():
    assert locate(SOURCE, "get_by_title").start_line == 4
    assert locate(SOURCE, "json_debug").source.startswith("    def json_debug")


def test_reviewer_accepts_a_real_fix():
    fn = locate(SOURCE, "get_by_title")
    new = 'def get_by_title(book_title):\n    return "your book"\n'
    patched, diff, rules = review(SOURCE, draft(fn.source, new), fn, "books.py")
    assert "anyone's" not in patched and "-    if vuln:" in diff and len(rules) == 5


@pytest.mark.parametrize("new,reason", [
    ('def get_by_title(book_title):\n    if not vuln:\n        return "your book"\n'
     '    return "your book"\n', "vulnerable switch"),
    ('def get_by_title(book_title):\n    import os\n    return os.name\n', "forbidden|imports"),
])
def test_reviewer_rejects_unsafe_drafts(new, reason):
    fn = locate(SOURCE, "get_by_title")
    with pytest.raises(PatchRejected, match=reason):
        review(SOURCE, draft(fn.source, new), fn, "books.py")


def test_reviewer_rejects_edits_outside_the_function():
    fn = locate(SOURCE, "get_by_title")
    with pytest.raises(PatchRejected, match="outside"):
        review(SOURCE, draft("from app import vuln", "vuln = 0"), fn, "books.py")


def test_reference_fixes_pass_review_against_the_pinned_source(target):
    root = TARGETS_DIR / "vampi" / "upstream"
    if not root.exists():
        pytest.skip("VAmPI is not set up (uv run python -m swarm setup vampi)")
    for s in target.scenarios:
        source = (root / s.fix.file).read_text()
        fn = locate(source, s.fix.function)
        review(source, draft(fn.source, REFERENCE_FIXES["vampi"][s.id]), fn, s.fix.file)


def test_generated_regression_tests_are_valid_python(target):
    for s in target.scenarios:
        ast.parse(write_test(target, s))


def test_scripted_pushes_replace_one_function_and_stay_in_scope(target):
    root = TARGETS_DIR / "vampi" / "upstream"
    if not root.exists():
        pytest.skip("VAmPI is not set up (uv run python -m swarm setup vampi)")
    guarded = {(s.fix.file, s.fix.function) for s in target.scenarios}
    for push in load_pushes("vampi"):
        assert (push.file, push.function) in guarded, push.id
        source = (root / push.file).read_text()
        out = replace_function(source, push.function, push.code)
        assert out != source and "vuln" not in push.code
        ast.parse(out)
        assert locate(out, push.function).source.strip() == push.code.strip()
