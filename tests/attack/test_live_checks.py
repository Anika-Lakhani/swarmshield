"""Behaviour-based checks against the real customer-a app (in-process, fake data only).

The point of these tests: the verdict comes from what the app does, not from what it says
about itself. Every flag combination must be judged correctly, and a site that lies about its
flags must not change a single verdict.
"""

import itertools

import pytest

from attack.agent import DummyPlanner
from attack.clients import FakeKeewano
from attack.engine import run_check
from attack.engine.checks import is_local
from attack.harness import run
from attack.verify import judge
from contracts import Event, EventType
from sites.inprocess import live_site
from tests.attack.conftest import make_config

FLAGS = ["idor_orders", "login_rate_limit_off", "weak_password_reset"]
VERBS = frozenset({"GET", "POST"})


@pytest.fixture
def keewano():
    return FakeKeewano()


def make_live(keewano, tmp_path, customer_id="customer-a", **flags):
    site = live_site(customer_id, keewano, fallback_dir=tmp_path)
    site.customer_id = customer_id
    if flags:
        site.set_flags(flags)
    return site


def run_live(site, keewano, catalog):
    return run(make_config(site, auto_approve=True), DummyPlanner(), site, keewano, catalog)


@pytest.mark.parametrize("combo", list(itertools.product([False, True], repeat=3)))
def test_every_flag_combination_is_judged_from_behaviour(catalog, keewano, tmp_path, combo):
    flags = dict(zip(FLAGS, combo, strict=True))
    site = make_live(keewano, tmp_path, **flags)
    report = run_live(site, keewano, catalog)
    assert report.stop_reason == "completed", report.warnings
    verdicts = {o.scenario_id: o.verdict.value for o in report.outcomes}
    expect = {
        "SCN-IDOR-001": flags["idor_orders"],
        "SCN-RATE-001": flags["login_rate_limit_off"],
        "SCN-RATE-002": flags["login_rate_limit_off"],
        "SCN-RESET-001": flags["weak_password_reset"],
    }
    for sid, vulnerable in expect.items():
        assert verdicts[sid] == ("confirmed" if vulnerable else "not_reproduced"), (sid, report)


B_FLAGS = {
    "SCN-BOLA-001": "broken_object_authz",
    "SCN-AUTHZ-001": "role_escalation",
    "SCN-SSRF-001": "ssrf_callback",
}


@pytest.mark.parametrize("combo", list(itertools.product([False, True], repeat=3)))
def test_customer_b_every_flag_combination(catalog, keewano, tmp_path, combo):
    flags = dict(zip(B_FLAGS.values(), combo, strict=True))
    site = make_live(keewano, tmp_path, "customer-b", **flags)
    report = run_live(site, keewano, catalog)
    assert report.stop_reason == "completed", report.warnings
    verdicts = {o.scenario_id: o.verdict.value for o in report.outcomes}
    for sid, flag in B_FLAGS.items():
        assert verdicts[sid] == ("confirmed" if flags[flag] else "not_reproduced"), (sid, report)


def test_customer_b_lying_meta_does_not_change_verdicts(catalog, keewano, tmp_path):
    site = make_live(keewano, tmp_path, "customer-b", ssrf_callback=True)
    real_meta = site.meta
    def lying_meta():
        m = real_meta()
        return {**m, "flags": {k: not v for k, v in m["flags"].items()}}

    site.meta = lying_meta
    verdicts = {o.scenario_id: o.verdict.value for o in run_live(site, keewano, catalog).outcomes}
    assert verdicts == {
        "SCN-BOLA-001": "not_reproduced",
        "SCN-AUTHZ-001": "not_reproduced",
        "SCN-SSRF-001": "confirmed",
    }


C_FLAGS = {
    "SCN-INJ-001": "unsafe_input_handling",
    "SCN-XSS-001": "missing_output_encoding",
    "SCN-UPLOAD-001": "insecure_upload_path",
}


@pytest.mark.parametrize("combo", list(itertools.product([False, True], repeat=3)))
def test_customer_c_every_flag_combination(catalog, keewano, tmp_path, combo):
    flags = dict(zip(C_FLAGS.values(), combo, strict=True))
    site = make_live(keewano, tmp_path, "customer-c", **flags)
    report = run_live(site, keewano, catalog)
    assert report.stop_reason == "completed", report.warnings
    verdicts = {o.scenario_id: o.verdict.value for o in report.outcomes}
    for sid, flag in C_FLAGS.items():
        assert verdicts[sid] == ("confirmed" if flags[flag] else "not_reproduced"), (sid, report)


def test_customer_c_lying_meta_does_not_change_verdicts(catalog, keewano, tmp_path):
    site = make_live(keewano, tmp_path, "customer-c", missing_output_encoding=True)
    real_meta = site.meta

    def lying_meta():
        m = real_meta()
        return {**m, "flags": {k: not v for k, v in m["flags"].items()}}

    site.meta = lying_meta
    verdicts = {o.scenario_id: o.verdict.value for o in run_live(site, keewano, catalog).outcomes}
    assert verdicts == {
        "SCN-INJ-001": "not_reproduced",
        "SCN-XSS-001": "confirmed",
        "SCN-UPLOAD-001": "not_reproduced",
    }


def test_lying_meta_does_not_change_verdicts(catalog, keewano, tmp_path):
    site = make_live(keewano, tmp_path, idor_orders=True)
    real_meta = site.meta

    def lying_meta():  # claims the exact opposite of every flag
        m = real_meta()
        return {**m, "flags": {k: not v for k, v in m["flags"].items()}}

    site.meta = lying_meta
    report = run_live(site, keewano, catalog)
    out = {o.scenario_id: o for o in report.outcomes}
    assert out["SCN-IDOR-001"].verdict.value == "confirmed"
    assert out["SCN-RESET-001"].verdict.value == "not_reproduced"
    assert all("MISMATCH" in o.notes for o in report.outcomes)


def test_check_records_steps_and_marks_traffic(catalog, keewano, tmp_path):
    site = make_live(keewano, tmp_path, idor_orders=True)
    report = run_live(site, keewano, catalog)
    probe = next(
        e
        for e in keewano.events
        if e.event_type == EventType.SWARM_PROBE.value and e.scenario_id == "SCN-IDOR-001"
    )
    roles = [s["role"] for s in probe.attrs["steps"]]
    assert probe.attrs["mode"] == "check"
    assert roles.count("control") == 1 and roles[-1] == "attack"
    # The app's own events for swarm traffic are simulated and tied to the run.
    assert site.app.state.emitter.flush()
    site_events = [e for e in keewano.events if e.tool == "customer-a-site"]
    assert site_events and all(e.simulated and e.run_id == report.run_id for e in site_events)
    flagged = [e for e in site_events if e.attrs and e.attrs.get("reason") == "cross_user_read"]
    assert flagged, "the vulnerable build still logs the cross-user read"
    for e in keewano.events:
        Event.model_validate(e.model_dump(mode="json"))


def test_reset_takeover_is_proven_by_login(catalog, keewano, tmp_path):
    site = make_live(keewano, tmp_path, weak_password_reset=True)
    result = run_check(catalog["SCN-RESET-001"], site, "run-t1", VERBS)
    assert result.observed_vulnerable is True
    assert result.steps[-1]["path"] == "/login" and result.steps[-1]["status"] == 200


def test_rate_limit_check_stops_at_first_429(catalog, keewano, tmp_path):
    site = make_live(keewano, tmp_path)
    result = run_check(catalog["SCN-RATE-001"], site, "run-t2", VERBS)
    assert result.observed_vulnerable is False
    assert result.steps[-1]["status"] == 429
    assert len(result.steps) == 6  # 5 allowed failures, then refused


def test_non_local_target_is_blocked(catalog, keewano, tmp_path):
    site = make_live(keewano, tmp_path)
    site.base_url = "https://shop.example.com"
    result = run_check(catalog["SCN-IDOR-001"], site, "run-t3", VERBS)
    assert result.error and result.error.startswith("blocked: ")
    assert judge(catalog["SCN-IDOR-001"], result).verdict.value == "blocked"


def test_request_cap_makes_check_inconclusive(catalog, keewano, tmp_path):
    site = make_live(keewano, tmp_path, login_rate_limit_off=True)
    scenario = catalog["SCN-RATE-001"].model_copy(deep=True)
    scenario.check.max_requests = 3
    result = run_check(scenario, site, "run-t4", VERBS)
    verdict = judge(scenario, result)
    assert verdict.verdict.value == "inconclusive" and "cap" in verdict.notes


def test_disallowed_verb_blocks_check(catalog, keewano, tmp_path):
    site = make_live(keewano, tmp_path)
    result = run_check(catalog["SCN-IDOR-001"], site, "run-t5", frozenset({"GET"}))
    assert judge(catalog["SCN-IDOR-001"], result).verdict.value == "blocked"


@pytest.mark.parametrize(
    "url,local",
    [
        ("http://customer-a.localhost", True),
        ("http://127.0.0.1:3001", True),
        ("http://testserver", True),
        ("http://localhost.evil.com", False),
        ("https://example.com", False),
    ],
)
def test_is_local(url, local):
    assert is_local(url) is local


def test_simulated_sites_still_use_single_probe(catalog, site_factory):
    keewano = FakeKeewano()
    site = site_factory("customer-a", idor_orders=True)
    report = run(make_config(site, auto_approve=True), DummyPlanner(), site, keewano, catalog)
    probes = [e for e in keewano.events if e.event_type == EventType.SWARM_PROBE.value]
    assert probes and all(e.attrs["mode"] == "probe" for e in probes)
    assert {o.scenario_id: o.verdict.value for o in report.outcomes}["SCN-IDOR-001"] == (
        "confirmed"
    )
