"""The run surface: async runs, the one-run-per-customer lock, degraded surfacing, the
generated/approval review gates, flags, and the Fix loop over the in-process demo world."""

import shutil
import threading
import time

import pytest
from fastapi.testclient import TestClient

from attack.agent import DummyPlanner
from attack.catalog import load_catalog
from attack.catalog.generation import DEFAULT_CATALOG_DIR
from attack.remediate import DummyFlagFixer, FixRequest, GeminiFlagFixer
from attack.remediate.patch import Edit, PatchProposal, PatchRejected, ReferencePatcher
from dashboard.app import create_app
from dashboard.demo import DemoWorld, RunBusy, RunOptions


def world(tmp_path, **kw):
    kw.setdefault("planner", DummyPlanner())
    kw.setdefault("fixer", DummyFlagFixer())
    kw.setdefault("patcher", ReferencePatcher())  # never call a live model from tests
    return DemoWorld(memory_dir=tmp_path, **kw)


def wait(w, run_id, tries=200):
    for _ in range(tries):
        st = w.run_status(run_id)
        if st["status"] in ("done", "error"):
            return st
        time.sleep(0.02)
    raise AssertionError("run did not finish")


# -- async run + progress ------------------------------------------------------------------


def test_async_run_confirms_seeded_weakness(tmp_path):
    w = world(tmp_path)
    run_id = w.start_run("customer-a", RunOptions())
    st = wait(w, run_id)
    assert st["status"] == "done"
    assert st["report"]["counts"].get("confirmed", 0) >= 1
    assert st["planned"] is not None and st["probed"] >= 1
    vulns = w.data.vulnerabilities("customer-a")["vulnerabilities"]
    assert "SCN-IDOR-001" in [v["scenario_id"] for v in vulns]


class BlockingPlanner:
    def __init__(self):
        self.entered = threading.Event()
        self.release = threading.Event()

    def plan(self, request):
        self.entered.set()
        self.release.wait(5)
        return DummyPlanner().plan(request)


def test_one_run_per_customer(tmp_path):
    bp = BlockingPlanner()
    w = world(tmp_path, planner=bp)
    run_id = w.start_run("customer-a", RunOptions())
    assert bp.entered.wait(5)
    with pytest.raises(RunBusy):
        w.start_run("customer-a", RunOptions())
    bp.release.set()
    assert wait(w, run_id)["status"] == "done"
    # lock releases: a second run is allowed once the first finished
    assert w.start_run("customer-a", RunOptions())


class DegradedPlanner:
    def plan(self, request):
        plan = DummyPlanner().plan(request)
        return plan.model_copy(
            update={
                "degraded": True,
                "error": "RESOURCE_EXHAUSTED: quota",
                "planner": "dummy-fallback",
            }
        )


def test_degraded_planner_is_surfaced(tmp_path):
    w = world(tmp_path, planner=DegradedPlanner())
    job = w.run_sync("customer-a", RunOptions())
    assert job.report.plan.degraded and "quota" in job.report.plan.error
    assert w.run_status(job.run_id)["report"]["plan"]["degraded"] is True


def test_unknown_run_raises(tmp_path):
    with pytest.raises(KeyError):
        world(tmp_path).run_status("run-nope")


# -- flags ---------------------------------------------------------------------------------


def flags_of(w, cid):
    return w.sites[cid].meta()["flags"]


def test_every_customer_runs_a_real_app_unless_asked_not_to(tmp_path):
    w = world(tmp_path)
    assert all(w.sites[c].live is True for c in ("customer-a", "customer-b", "customer-c"))
    simulated = world(tmp_path, live_sites=False)
    assert not any(getattr(site, "live", False) for site in simulated.sites.values())
    job = w.run_sync("customer-a", RunOptions(offline=True))
    notes = {o.scenario_id: o.notes for o in job.report.outcomes}
    assert notes["SCN-IDOR-001"].startswith("observed: a second account read object")


def test_flags_toggle_and_reset(tmp_path):
    w = world(tmp_path)
    assert flags_of(w, "customer-a")["idor_orders"] is True
    w.set_flags("customer-a", {"idor_orders": False})
    assert flags_of(w, "customer-a")["idor_orders"] is False
    w.set_flags("customer-a", {"login_rate_limit_off": True})
    w.reset_demo("customer-a")
    assert flags_of(w, "customer-a") == {
        "idor_orders": True,
        "login_rate_limit_off": False,
        "weak_password_reset": False,
    }


def test_unknown_flag_rejected(tmp_path):
    with pytest.raises(KeyError):
        world(tmp_path).set_flags("customer-a", {"not_a_flag": True})


# -- fix -----------------------------------------------------------------------------------


def test_code_patch_fixes_weakness_with_flag_still_on(tmp_path):
    w = world(tmp_path)
    wait(w, w.start_run("customer-a", RunOptions()))
    site = w.sites["customer-a"]
    rev_before = site.meta()["code_revision"]

    proposal = w.propose_fix("customer-a", "SCN-IDOR-001")
    assert proposal["mode"] == "code_patch" and proposal["functions"] == ["get_order"]
    assert '-        check_owner = not flags.get("idor_orders", False)' in proposal["diff"]
    assert site.source == site.original_source  # proposing deploys nothing

    result = w.fix("customer-a", "SCN-IDOR-001", proposal["proposal_id"])
    assert result["fixed"] is True and result["verdict"] == "not_reproduced"
    assert result["flag_still_on"] is True  # the code holds, not the flag
    assert flags_of(w, "customer-a")["idor_orders"] is True
    assert result["regressions"] == [] and "SCN-RATE-001" in result["checked"]
    assert site.meta()["code_revision"] != rev_before
    assert 'flags.get("idor_orders"' not in site.source and site.patches == ["SCN-IDOR-001"]
    vulns = w.data.vulnerabilities("customer-a")["vulnerabilities"]
    assert "SCN-IDOR-001" not in [v["scenario_id"] for v in vulns]

    with pytest.raises(PatchRejected, match="already patched"):
        w.propose_fix("customer-a", "SCN-IDOR-001")
    w.reset_demo("customer-a")
    assert site.source == site.original_source and site.patches == []


class _CosmeticPatcher:
    """Valid, in-scope edit that changes a message and fixes nothing."""

    name = "cosmetic"

    def propose(self, request):
        edit = Edit(old='raise HTTPException(404, "order not found")',
                    new='raise HTTPException(404, "order missing")')
        return PatchProposal(edits=[edit], rationale="tweak"), None


def test_patch_that_does_not_hold_is_rolled_back(tmp_path):
    w = world(tmp_path, patcher=_CosmeticPatcher())
    wait(w, w.start_run("customer-a", RunOptions()))
    site = w.sites["customer-a"]
    result = w.fix("customer-a", "SCN-IDOR-001")
    assert result["patcher"] == "cosmetic"
    assert result["fixed"] is False and result["rolled_back"] is True
    assert result["verdict"] == "confirmed"
    assert site.source == site.original_source and site.patches == []


def test_proposal_ids_are_single_use_and_scoped(tmp_path):
    w = world(tmp_path)
    wait(w, w.start_run("customer-a", RunOptions()))
    pid = w.propose_fix("customer-a", "SCN-IDOR-001")["proposal_id"]
    with pytest.raises(KeyError):
        w.fix("customer-a", "SCN-RESET-001", pid)  # proposal is for another scenario
    with pytest.raises(KeyError):
        w.fix("customer-a", "SCN-IDOR-001", pid)  # ...and was consumed by that attempt


def test_simulated_customer_still_uses_flag_fix(tmp_path):
    w = world(tmp_path, live_sites=False)
    w.set_flags("customer-c", {"unsafe_input_handling": True})
    assert not w.patchable("customer-c")
    result = w.fix("customer-c", "SCN-INJ-001")
    assert result["mode"] == "flag" and result["fixed"] is True
    with pytest.raises(KeyError):
        w.propose_fix("customer-c", "SCN-INJ-001")


def test_fix_unknown_scenario_rejected(tmp_path):
    with pytest.raises(KeyError):
        world(tmp_path).fix("customer-a", "SCN-DOES-NOT-EXIST")


# -- generated review gate -----------------------------------------------------------------


def test_generate_then_promote_and_reject(tmp_path):
    cat_dir = tmp_path / "scenarios"
    shutil.copytree(DEFAULT_CATALOG_DIR, cat_dir)
    w = world(tmp_path, catalog_dir=cat_dir)
    w.run_sync("customer-c", RunOptions(offline=True, generate_max=2))
    gen = w.generated_scenarios("customer-c")["generated"]
    assert gen and all(g["id"].startswith("SCN-GEN-") for g in gen)
    assert all(g["runs"] >= 1 for g in gen)  # ran during the cycle, so promotable

    out = w.promote(gen[0]["id"])
    assert out["path"].endswith(".generated.yaml")
    assert gen[0]["id"] in load_catalog(cat_dir)  # now in the permanent catalog

    w.reject(gen[1]["id"])
    after = {g["id"]: g["status"] for g in w.generated_scenarios("customer-c")["generated"]}
    assert after[gen[0]["id"]] == "promoted" and after[gen[1]["id"]] == "rejected"


# -- approval gate -------------------------------------------------------------------------


def test_approvals_when_gate_on(tmp_path):
    w = world(tmp_path)
    job = w.run_sync("customer-a", RunOptions(auto_approve=False))
    pending = w.approvals("customer-a")["approvals"]
    assert any(a["scenario_id"] == "SCN-IDOR-001" for a in pending)
    item = pending[0]
    w.approve(item["run_id"], item["scenario_id"])
    still = w.approvals("customer-a")["approvals"]
    assert not any(
        a["run_id"] == item["run_id"] and a["scenario_id"] == item["scenario_id"] for a in still
    )
    assert job.report is not None


# -- HTTP surface --------------------------------------------------------------------------


def test_http_run_and_gates(tmp_path):
    c = TestClient(create_app(world=world(tmp_path)))
    assert c.get("/api/features").json() == {"write": True}
    run_id = c.post("/api/customer/customer-a/run", json={}).json()["run_id"]
    for _ in range(200):
        st = c.get(f"/api/run/{run_id}").json()
        if st["status"] in ("done", "error"):
            break
        time.sleep(0.02)
    assert st["status"] == "done" and st["report"]["counts"].get("confirmed", 0) >= 1
    assert c.get("/api/run/run-nope").status_code == 404

    flags = c.put("/api/customer/customer-a/flags", json={"flags": {"idor_orders": False}}).json()
    assert {x["flag"]: x["on"] for x in flags["flags"]}["idor_orders"] is False
    assert c.post("/api/customer/customer-a/reset").status_code == 200

    prop = c.post("/api/customer/customer-a/fix/propose", json={"scenario_id": "SCN-IDOR-001"})
    assert prop.status_code == 200 and prop.json()["diff"].startswith("--- a/sites/customer_a/")
    body = {"scenario_id": "SCN-IDOR-001", "proposal_id": prop.json()["proposal_id"]}
    fixed = c.post("/api/customer/customer-a/fix", json=body).json()
    assert fixed["fixed"] is True and fixed["mode"] == "code_patch"
    again = c.post("/api/customer/customer-a/fix/propose", json={"scenario_id": "SCN-IDOR-001"})
    assert again.status_code == 422
    assert c.get("/api/customer/customer-a/patchable").json() == {"patchable": True}
    assert c.get("/api/customer/customer-c/patchable").json() == {"patchable": True}
    bad = c.post("/api/customer/customer-a/fix", json={"scenario_id": "SCN-NOPE"})
    assert bad.status_code == 400
    assert c.get("/api/customer/customer-a/generated").json() == {"generated": []}


def test_read_only_app_has_no_write_features(tmp_path):
    from attack.clients.fakes import FakeKeewano
    from dashboard.data import DashboardData

    data = DashboardData(events=FakeKeewano(), site_factory=lambda cid: None, memory_dir=tmp_path)
    c = TestClient(create_app(data))
    assert c.get("/api/features").json() == {"write": False}
    assert c.post("/api/customer/customer-a/run", json={}).status_code == 404


# -- the fixer's code-side guardrail -------------------------------------------------------


class _Resp:
    def __init__(self, text):
        self.text = text
        self.usage_metadata = None


class _FakeClient:
    def __init__(self, text):
        self.models = type("M", (), {"generate_content": lambda _s, **k: _Resp(text)})()


def _req():
    return FixRequest(
        customer_id="customer-a",
        scenario_id="SCN-IDOR-001",
        invariant="own orders only",
        allowed_flags=["idor_orders"],
    )


def test_gemini_fixer_accepts_in_scope_choice():
    fixer = GeminiFlagFixer(client=_FakeClient('{"flag": "idor_orders", "rationale": "ok"}'))
    assert fixer.decide(_req()).flag == "idor_orders"


def test_gemini_fixer_rejects_out_of_scope_choice():
    fixer = GeminiFlagFixer(client=_FakeClient('{"flag": "ssrf_callback", "rationale": "nope"}'))
    decision = fixer.decide(_req())
    assert decision.flag == "idor_orders" and "fallback" in decision.rationale
