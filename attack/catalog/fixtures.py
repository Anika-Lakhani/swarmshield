"""Synthetic fixture values referenced by scenarios as `fixture:<name>`.

Only made-up values live here; probes never carry real user data.
"""

SESSION_USER = "user-1001"
OTHER_USER = "user-2002"

FIXTURES: dict[str, str] = {
    "other_order": "ORD-90002",
    "other_account": "ACC-90002",
    "synthetic_user": "synthetic.user@example.test",
    "wrong_password": "not-the-password",
    "wrong_otp": "000000",
    "guessable_token": "123456",
    "internal_marker_url": "http://probe-sink.invalid/swarmshield-marker",
    "injection_marker": "SWARMSHIELD_MARKER'",
    "markup_marker": "<swarm-marker>",
    "traversal_name": "../swarmshield-marker.txt",
    "benign_content": "swarmshield benign marker",
    # Pentest accounts a customer provisions for the scanner on its demo app (fake values).
    "pentest_attacker": "attacker@swarmshield.test",
    "pentest_attacker_password": "attacker-demo-pass",
    "pentest_victim": "victim@swarmshield.test",
    "pentest_victim_password": "victim-demo-pass",
    "pentest_throttle": "throttle@swarmshield.test",
    "pentest_reset_victim": "reset-victim@swarmshield.test",
    "pentest_tenant_a": "member@alpha.pentest.test",
    "pentest_tenant_a_password": "alpha-pentest-pass",
    "pentest_tenant_b": "member@bravo.pentest.test",
    "pentest_tenant_b_password": "bravo-pentest-pass",
    # Callback targets for the SSRF check. The demo app resolves these on a simulated
    # network; the scanner itself never contacts them.
    "allowed_webhook_url": "https://hooks.partner.test/swarmshield",
    "internal_metadata_url": "http://169.254.169.254/latest/meta-data/",
    "pentest_editor": "editor@cms.pentest.test",
    "pentest_editor_password": "cms-pentest-pass",
}

PREFIX = "fixture:"


class FixtureError(KeyError):
    pass


def resolve(value: str) -> str:
    """Resolve `fixture:<name>`; any other string passes through unchanged."""
    if not value.startswith(PREFIX):
        return value
    name = value[len(PREFIX) :]
    try:
        return FIXTURES[name]
    except KeyError:
        raise FixtureError(f"unknown fixture {name!r}") from None
