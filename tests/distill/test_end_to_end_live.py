"""The cross-customer loop against the two REAL demo apps (in-process, fake data only).

customer-a's IDOR is found by behaviour, generalized into a tenant-neutral lesson, handed to
customer-b's planner, and customer-b's own BOLA is then found by behaviour too. Two independent
reproductions raise the lesson's confidence. No FakeSite anywhere in this file.
"""

from attack.agent import DummyPlanner
from attack.clients import FakeKeewano
from attack.harness import ApprovalQueue, RunConfig
from attack.harness import context as a_context
from attack.harness import run as harness_run
from distill.customer_analysis.analyze import analyze
from distill.customer_analysis.patch import apply_patch, parse_entry, read_entries
from distill.privacy.scanners import scan
from distill.scaffold import scaffold
from distill.shared_updater.__main__ import main as shared_cli
from distill.shared_updater.corpus import Store
from sites.inprocess import live_site

OBJ = "SI-object_access_authz"


class RecordingPlanner(DummyPlanner):
    def plan(self, request):
        self.request = request
        return super().plan(request)


def live_run(memory, catalog, customer_id, **flags):
    keewano = FakeKeewano()
    site = live_site(customer_id, keewano, fallback_dir=memory)
    if flags:
        site.set_flags(flags)
    config = RunConfig(customer_id=customer_id, objective="test", target_allowlist=[site.base_url])
    planner = RecordingPlanner()
    report = harness_run(
        config, planner, site, keewano, catalog, ApprovalQueue(memory / "approvals.json"), memory
    )
    assert site.app.state.emitter.flush()
    page = memory / "customers" / f"{customer_id}.md"
    kv = a_context.read_knowledge_version(memory)
    result = analyze(customer_id, keewano.events, page.read_text(), catalog, knowledge_version=kv)
    page.write_text(apply_patch(page.read_text(), result.patch))
    return planner.request, report, page


def share(memory, customer_id, cls):
    base = ["--memory-dir", str(memory)]
    assert shared_cli([*base, "approve", "--customer", customer_id, "--class", cls]) == 0
    assert shared_cli([*base, "update"]) == 0


def test_real_idor_on_a_teaches_b_which_confirms_real_bola(tmp_path, catalog):
    scaffold(tmp_path)

    request_a, report_a, page_a = live_run(tmp_path, catalog, "customer-a", idor_orders=True)
    verdicts_a = {o.scenario_id: o for o in report_a.outcomes}
    assert verdicts_a["SCN-IDOR-001"].verdict.value == "confirmed"
    assert verdicts_a["SCN-IDOR-001"].notes.startswith("observed:")
    assert request_a.shared_lessons == []
    finding_a = parse_entry(read_entries(page_a.read_text())[5]["F-SCN-IDOR-001"])
    assert finding_a.tail["status"] == "open"
    share(tmp_path, "customer-a", "idor")

    request_b, report_b, page_b = live_run(
        tmp_path, catalog, "customer-b", broken_object_authz=True
    )
    (lesson,) = request_b.shared_lessons
    assert lesson.id == OBJ and scan(lesson.text) == []
    verdicts_b = {o.scenario_id: o for o in report_b.outcomes}
    assert verdicts_b["SCN-BOLA-001"].verdict.value == "confirmed"
    assert "acc-2090" in verdicts_b["SCN-BOLA-001"].notes  # proven by an actual cross-org read
    assert verdicts_b["SCN-SSRF-001"].verdict.value == "not_reproduced"
    assert "F-SCN-BOLA-001" in read_entries(page_b.read_text())[5]

    share(tmp_path, "customer-b", "bola")
    item = Store(tmp_path).load().items[OBJ]
    assert (len(item.sources), item.confidence) == (2, "high")
