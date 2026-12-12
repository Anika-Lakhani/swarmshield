"""Code-patch remediation: locating vulnerable code, the validator's guardrails, the Gemini
patcher's fallback, and that each reference fix really fixes its weakness in the real app."""

import itertools
from pathlib import Path

import pytest

from attack.agent import DummyPlanner
from attack.clients import FakeKeewano
from attack.harness import run
from attack.remediate.patch import (
    REFERENCE_FIXES,
    Edit,
    GeminiPatcher,
    PatchProposal,
    PatchRejected,
    PatchRequest,
    ReferencePatcher,
    locate_flag_functions,
    propose_patch,
    validate,
)
from sites.inprocess import live_site, redeploy
from tests.attack.conftest import make_config

APP_A = "sites/customer_a/app.py"
APP_B = "sites/customer_b/app.py"
APP_C = "sites/customer_c/app.py"
CUSTOMER = {APP_A: "customer-a", APP_B: "customer-b", APP_C: "customer-c"}
FLAG_FILE = {
    "idor_orders": APP_A,
    "login_rate_limit_off": APP_A,
    "weak_password_reset": APP_A,
    "broken_object_authz": APP_B,
    "role_escalation": APP_B,
    "ssrf_callback": APP_B,
    "unsafe_input_handling": APP_C,
    "missing_output_encoding": APP_C,
    "insecure_upload_path": APP_C,
}
FLAG_SCENARIOS = {
    "idor_orders": ["SCN-IDOR-001"],
    "login_rate_limit_off": ["SCN-RATE-001", "SCN-RATE-002"],
    "weak_password_reset": ["SCN-RESET-001"],
    "broken_object_authz": ["SCN-BOLA-001"],
    "role_escalation": ["SCN-AUTHZ-001"],
    "ssrf_callback": ["SCN-SSRF-001"],
    "unsafe_input_handling": ["SCN-INJ-001"],
    "missing_output_encoding": ["SCN-XSS-001"],
    "insecure_upload_path": ["SCN-UPLOAD-001"],
}


def src(path):
    return Path(path).read_text()


def request_for(flag):
    path = FLAG_FILE[flag]
    return PatchRequest(
        customer_id=CUSTOMER[path],
        scenario_id=FLAG_SCENARIOS[flag][0],
        title="t",
        invariant="i",
        weakness_class="w",
        flag=flag,
        file=path,
        functions=locate_flag_functions(src(path), flag),
    )


def test_locates_the_function_holding_each_vulnerable_branch():
    names = {f: [fn.name for fn in locate_flag_functions(src(p), f)] for f, p in FLAG_FILE.items()}
    assert names == {
        "idor_orders": ["get_order"],
        "login_rate_limit_off": ["limiter_on"],
        "weak_password_reset": ["new_reset_token"],
        "broken_object_authz": ["get_account"],
        "role_escalation": ["admin_users"],
        "ssrf_callback": ["webhook_test"],
        "unsafe_input_handling": ["run_search"],
        "missing_output_encoding": ["render_comment"],
        "insecure_upload_path": ["storage_path"],
    }


@pytest.mark.parametrize("flag", sorted(FLAG_FILE))
def test_reference_fix_validates_and_removes_the_flag_branch(flag):
    r = request_for(flag)
    patched, diff = validate(src(r.file), REFERENCE_FIXES[flag], r.functions, r.file)
    assert f'flags.get("{flag}"' not in patched
    assert diff.startswith(f"--- a/{r.file}\n+++ b/{r.file}\n")


@pytest.mark.parametrize("flag", sorted(FLAG_FILE))
def test_reference_fix_holds_with_every_flag_on_and_breaks_nothing(flag, catalog, tmp_path):
    customer = CUSTOMER[FLAG_FILE[flag]]
    keewano = FakeKeewano()
    site = live_site(customer, keewano, fallback_dir=tmp_path)
    all_on = {f: True for f, p in FLAG_FILE.items() if p == FLAG_FILE[flag]}
    site.set_flags(all_on)
    r = request_for(flag)
    patched, _ = validate(site.source, REFERENCE_FIXES[flag], r.functions, r.file)
    redeploy(site, patched)
    assert site.meta()["flags"] == all_on  # the vulnerable builds are still selected
    report = run(make_config(site, auto_approve=True), DummyPlanner(), site, keewano, catalog)
    verdicts = {o.scenario_id: o.verdict.value for o in report.outcomes}
    for sid, verdict in verdicts.items():
        fixed_here = sid in FLAG_SCENARIOS[flag]
        assert verdict == ("not_reproduced" if fixed_here else "confirmed"), (flag, verdicts)


@pytest.mark.parametrize("app", [APP_A, APP_B, APP_C])
def test_all_patches_for_one_app_stack(app, catalog, tmp_path):
    keewano = FakeKeewano()
    site = live_site(CUSTOMER[app], keewano, fallback_dir=tmp_path)
    app_flags = [f for f, p in FLAG_FILE.items() if p == app]
    site.set_flags(dict.fromkeys(app_flags, True))
    for flag in app_flags:
        fns = locate_flag_functions(site.source, flag)
        patched, _ = validate(site.source, REFERENCE_FIXES[flag], fns, app)
        redeploy(site, patched)
    report = run(make_config(site, auto_approve=True), DummyPlanner(), site, keewano, catalog)
    assert {o.verdict.value for o in report.outcomes} == {"not_reproduced"}


# --- the validator's guardrails ----------------------------------------------------------

IDOR_LINE = '        check_owner = not flags.get("idor_orders", False)\n'
NEW_FUNCTION = "        def helper():\n            pass\n        check_owner = 1\n"


def reject(edits, flag="idor_orders"):
    r = request_for(flag)
    with pytest.raises(PatchRejected) as e:
        validate(src(r.file), PatchProposal(edits=edits, rationale="x"), r.functions, r.file)
    return str(e.value)


@pytest.mark.parametrize(
    "edit,why",
    [
        (Edit(old="def products():", new="def products():  # x"), "outside"),
        (Edit(old="this text is not in the file", new="x"), "found 0 times"),
        (Edit(old="emit(", new="emit("), "found"),  # many occurrences
        (Edit(old=IDOR_LINE, new='        check_owner = os.getenv("X") is None\n'), "forbidden"),
        (Edit(old=IDOR_LINE, new="        import subprocess\n        check_owner = True\n"),
         "forbidden"),
        (Edit(old=IDOR_LINE, new='        check_owner = eval("True")\n'), "forbidden"),
        (Edit(old=IDOR_LINE, new="        check_owner = request.__class__\n"), "dunder"),
        (Edit(old=IDOR_LINE, new='        flags["idor_orders"] = False\n        check_owner = 1\n'),
         "writes to flags"),
        (Edit(old=IDOR_LINE, new="        flags.clear()\n        check_owner = True\n"),
         "writes to flags"),
        (Edit(old=IDOR_LINE, new="        check_owner = (\n"), "does not parse"),
        (Edit(old=IDOR_LINE, new=NEW_FUNCTION), "functions"),
        (Edit(old="   ", new="x"), "empty"),
        (Edit(old=IDOR_LINE, new=IDOR_LINE), "change nothing"),
    ],
)
def test_validator_rejects(edit, why):
    assert why in reject([edit])


def test_validator_rejects_too_many_and_overlapping_edits():
    assert "more than" in reject([Edit(old=IDOR_LINE, new="x")] * 7)
    overlap = [
        Edit(old=IDOR_LINE, new="        check_owner = True\n"),
        Edit(old='not flags.get("idor_orders", False)', new="True"),
    ]
    assert "overlap" in reject(overlap)
    assert "no edits" in reject([])


# --- Gemini patcher: model drafts, code decides --------------------------------------------


class _Resp:
    def __init__(self, text):
        self.text = text
        self.usage_metadata = None


class _FakeClient:
    def __init__(self, text):
        self.models = type("M", (), {"generate_content": lambda _s, **k: _Resp(text)})()


def gemini(proposal_json):
    return GeminiPatcher(client=_FakeClient(proposal_json))


def test_gemini_patch_accepted_when_valid():
    fix = REFERENCE_FIXES["role_escalation"].model_copy(update={"rationale": "require admin"})
    r = request_for("role_escalation")
    patch = propose_patch(r, src(r.file), gemini(fix.model_dump_json()))
    assert patch.patcher == "gemini" and patch.fallback_reason is None
    assert patch.rationale == "require admin"


def test_gemini_patch_rejected_falls_back_to_reference_and_says_why():
    bad = PatchProposal(
        edits=[Edit(old=IDOR_LINE, new='        check_owner = os.system("id") == 0\n')],
        rationale="trust me",
    )
    r = request_for("idor_orders")
    patch = propose_patch(r, src(r.file), gemini(bad.model_dump_json()))
    assert patch.patcher == "reference"
    assert "gemini patch rejected" in patch.fallback_reason and "forbidden" in patch.fallback_reason


def test_gemini_unparseable_reply_falls_back():
    r = request_for("ssrf_callback")
    patch = propose_patch(r, src(r.file), gemini("not json"))
    assert patch.patcher == "reference" and patch.fallback_reason


def test_reference_patcher_with_nothing_to_offer_raises():
    r = request_for("idor_orders").model_copy(update={"flag": "unknown_flag"})
    with pytest.raises(PatchRejected):
        propose_patch(r, src(r.file), ReferencePatcher())


def test_prompt_contains_only_the_vulnerable_functions():
    from attack.remediate.patch import build_user_message

    msg = build_user_message(request_for("idor_orders"))
    assert "def get_order" in msg and "def login" not in msg and "def set_flags" not in msg


def test_flag_combinations_still_covered():  # guard: the matrix above spans every flag
    assert set(itertools.chain.from_iterable(FLAG_SCENARIOS.values())) == {
        "SCN-IDOR-001", "SCN-RATE-001", "SCN-RATE-002", "SCN-RESET-001",
        "SCN-BOLA-001", "SCN-AUTHZ-001", "SCN-SSRF-001",
        "SCN-INJ-001", "SCN-XSS-001", "SCN-UPLOAD-001",
    }
