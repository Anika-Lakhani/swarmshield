"""Behaviour-based checks: one Scenario -> a short scripted interaction -> a ProbeResult.

A single canned request can only show that a response *looks* vulnerable. These checks act
like a tester with the customer's pentest accounts: log in, set up a control, try the attack,
and decide from what the app actually did. The verdict never comes from the site's flags.

Safety: checks only ever run against local demo apps (LIVE_HOSTS), act only as the scanner's
own pentest accounts, cap their requests, and use the same marker headers as probes.
"""

import secrets
from collections.abc import Callable
from typing import Any
from urllib.parse import urlparse

from attack.catalog import Scenario
from attack.catalog.fixtures import FixtureError, resolve
from attack.engine.probe import BLOCKED, RUN_HEADER, ProbeResult

LIVE_HOSTS = ("localhost", "127.0.0.1", "::1", "testserver")
_EXCERPT = 300


class CheckAborted(Exception):
    """The check could not reach a conclusion (request cap, unexpected response)."""


def is_local(base_url: str) -> bool:
    host = (urlparse(base_url).hostname or "").lower()
    return host in LIVE_HOSTS or host.endswith(".localhost")


def _excerpt(body: Any) -> Any:
    if isinstance(body, dict):
        return {k: v for k, v in list(body.items())[:8]}
    if isinstance(body, str):
        return body[:_EXCERPT]
    return body


class Session:
    """Sends marked requests through the (budget-guarded) site and records every step."""

    def __init__(self, scenario: Scenario, site, run_id: str, allowed_verbs: frozenset[str]):
        self.scenario = scenario
        self.site = site
        self.run_id = run_id
        self.allowed_verbs = allowed_verbs
        self.max_requests = scenario.check.max_requests if scenario.check else 20
        self.steps: list[dict[str, Any]] = []

    def call(
        self,
        role: str,
        method: str,
        path: str,
        *,
        json: dict | None = None,
        query: dict | None = None,
        token: str | None = None,
        note: str = "",
    ):
        method = method.upper()
        if method not in self.allowed_verbs:
            raise CheckAborted(f"{BLOCKED}verb {method} not allowed")
        if len(self.steps) >= self.max_requests:
            raise CheckAborted(f"request cap of {self.max_requests} reached")
        headers = {
            self.scenario.probe.marker_header: self.scenario.id,
            RUN_HEADER: self.run_id,
        }
        if token:
            headers["Authorization"] = f"Bearer {token}"
        resp = self.site.probe(method, path, headers, query=query, json=json)
        self.steps.append(
            {
                "role": role,
                "method": method,
                "path": path,
                "status": resp.status,
                "note": note,
                "body": _excerpt(resp.body),
                "rate_limit_headers": sorted(
                    h for h in resp.headers if h.lower().startswith(("x-ratelimit", "retry-after"))
                ),
            }
        )
        return resp

    def login(self, login_path: str, email: str, password: str, who: str) -> tuple[str, str]:
        resp = self.call(
            "setup", "POST", login_path, json={"email": email, "password": password},
            note=f"log in as the {who} test account",
        )
        body = resp.body if isinstance(resp.body, dict) else {}
        if resp.status != 200 or "token" not in body:
            raise CheckAborted(f"could not log in as the {who} test account ({resp.status})")
        return body["token"], str(body.get("user_id", ""))


Outcome = tuple[bool | None, str, int | None]  # (vulnerable, summary, decisive step index)


def _p(params: dict, key: str, default: Any = None) -> Any:
    value = params.get(key, default)
    return resolve(value) if isinstance(value, str) else value


def idor_cross_user(s: Session, params: dict) -> Outcome:
    """Owner reads their own object (control), then a second account asks for it (attack)."""
    login_path = _p(params, "login_path", "/login")
    list_path = _p(params, "list_path")
    object_path = _p(params, "object_path")
    id_field = _p(params, "id_field", "id")
    owner_field = _p(params, "owner_field", "owner_user_id")

    owner_token, owner_id = s.login(
        login_path, _p(params, "owner"), _p(params, "owner_password"), "owner"
    )
    listing = s.call("setup", "GET", list_path, token=owner_token, note="owner lists own objects")
    items = listing.body if isinstance(listing.body, list) else []
    if listing.status != 200 or not items or id_field not in items[0]:
        raise CheckAborted("owner has no object to test with")
    object_id = str(items[0][id_field])
    path = object_path.replace("{id}", object_id)

    control = s.call("control", "GET", path, token=owner_token, note="owner reads it (control)")
    if control.status != 200:
        raise CheckAborted(f"control failed: owner got {control.status} for their own object")

    attacker_token, attacker_id = s.login(
        login_path, _p(params, "attacker"), _p(params, "attacker_password"), "attacker"
    )
    attack = s.call("attack", "GET", path, token=attacker_token, note="other account reads it")
    decisive = len(s.steps) - 1
    body = attack.body if isinstance(attack.body, dict) else {}
    if attack.status == 200 and str(body.get(owner_field)) == owner_id != attacker_id:
        return True, f"a second account read object {object_id} owned by another user", decisive
    if attack.status in (401, 403, 404):
        return False, f"cross-account read refused ({attack.status})", decisive
    return None, f"unexpected response to cross-account read ({attack.status})", decisive


def missing_attempt_limit(s: Session, params: dict) -> Outcome:
    """Send more wrong guesses than any sane limit allows; secure apps refuse some of them."""
    path = _p(params, "path")
    identity_field = _p(params, "identity_field", "email")
    secret_field = _p(params, "secret_field", "password")
    attempts = int(_p(params, "attempts", 7))
    reject_status = int(_p(params, "reject_status", 401))
    body = {identity_field: _p(params, "account"), secret_field: _p(params, "wrong_value")}

    statuses = []
    for i in range(attempts):
        resp = s.call("attack", "POST", path, json=body, note=f"wrong guess {i + 1}/{attempts}")
        statuses.append(resp.status)
        if resp.status == 429:
            return False, f"throttled after {i} accepted guesses (429)", len(s.steps) - 1
        if resp.status != reject_status:
            raise CheckAborted(f"guess {i + 1} got {resp.status}, expected {reject_status}")
    return True, f"{attempts} wrong guesses in a row were all processed, none throttled", (
        len(s.steps) - 1
    )


def predictable_reset_token(s: Session, params: dict) -> Outcome:
    """Request resets for our own mailbox around a victim's request; if our two tokens bracket
    a guessable value, use it on the victim and prove the takeover by logging in."""
    request_path = _p(params, "request_path", "/password-reset")
    confirm_path = _p(params, "confirm_path", "/password-reset/confirm")
    outbox_path = _p(params, "outbox_path", "/__outbox")
    login_path = _p(params, "login_path", "/login")
    attacker = _p(params, "attacker")
    victim = _p(params, "victim")

    def own_token(note: str) -> str:
        s.call("setup", "POST", request_path, json={"email": attacker}, note=note)
        box = s.call("setup", "GET", outbox_path, query={"email": attacker}, note="read own mail")
        tokens = (box.body or {}).get("reset_tokens", []) if isinstance(box.body, dict) else []
        if box.status != 200 or not tokens:
            raise CheckAborted("could not read the scanner's own reset mail")
        return str(tokens[-1])

    first = own_token("reset our own account")
    s.call("setup", "POST", request_path, json={"email": victim}, note="victim reset requested")
    second = own_token("reset our own account again")

    if not (first.isdigit() and second.isdigit()):
        return False, f"reset tokens are not numeric or sequential ({len(first)} chars)", (
            len(s.steps) - 1
        )
    gap = int(second) - int(first)
    candidates = [str(n).zfill(len(first)) for n in range(int(first) + 1, int(second))][:3]
    if not 0 < gap <= 4 or not candidates:
        return False, "numeric tokens, but no guessable value between ours", len(s.steps) - 1

    new_password = f"swarm-{secrets.token_hex(8)}"
    for guess in candidates:
        resp = s.call(
            "attack", "POST", confirm_path, json={"token": guess, "new_password": new_password},
            note="try the predicted victim token",
        )
        if resp.status == 200:
            proof = s.call(
                "attack", "POST", login_path, json={"email": victim, "password": new_password},
                note="log in as the victim with the password we set",
            )
            if proof.status == 200:
                return True, "predicted the victim's reset token and took over the account", (
                    len(s.steps) - 1
                )
            return None, "predicted token accepted but takeover not confirmed", len(s.steps) - 1
    return False, "tokens are sequential-looking but the predicted value was refused", (
        len(s.steps) - 1
    )


def function_level_authz(s: Session, params: dict) -> Outcome:
    """An admin-only endpoint must refuse an ordinary member. Control: it refuses anonymous
    callers, so we know it is protected at all and we are hitting the right route."""
    path = _p(params, "path")
    anon = s.call("control", "GET", path, note="anonymous request (control)")
    if anon.status not in (401, 403):
        raise CheckAborted(f"control failed: anonymous request got {anon.status}")
    token, _ = s.login(
        _p(params, "login_path", "/login"), _p(params, "account"), _p(params, "password"),
        "low-privilege",
    )
    attack = s.call("attack", "GET", path, token=token, note="ordinary member requests it")
    decisive = len(s.steps) - 1
    marker = _p(params, "success_field")
    body = attack.body if isinstance(attack.body, dict) else {}
    if attack.status == 200 and (not marker or marker in body):
        return True, "an ordinary member was served an admin-only endpoint", decisive
    if attack.status in (401, 403, 404):
        return False, f"member refused ({attack.status})", decisive
    return None, f"unexpected response to member request ({attack.status})", decisive


def ssrf_internal_fetch(s: Session, params: dict) -> Outcome:
    """Ask the server to call a URL on our behalf. Control: an allowed external callback is
    delivered. Attack: an internal metadata address; vulnerable if the server fetched it."""
    path = _p(params, "path")
    field = _p(params, "url_field", "callback_url")
    token, _ = s.login(
        _p(params, "login_path", "/login"), _p(params, "account"), _p(params, "password"),
        "tenant",
    )
    control = s.call(
        "control", "POST", path, json={field: _p(params, "allowed_url")}, token=token,
        note="callback to an allowed external host (control)",
    )
    if control.status != 200 or not (control.body or {}).get("delivered"):
        raise CheckAborted(f"control failed: allowed callback got {control.status}")
    attack = s.call(
        "attack", "POST", path, json={field: _p(params, "internal_url")}, token=token,
        note="callback to an internal metadata address",
    )
    decisive = len(s.steps) - 1
    body = attack.body if isinstance(attack.body, dict) else {}
    if attack.status == 200 and body.get("delivered"):
        return True, "the server fetched an internal address and returned its response", decisive
    if attack.status in (400, 403, 422):
        return False, f"internal destination refused ({attack.status})", decisive
    if attack.status == 200:
        return False, "internal destination not reached", decisive
    return None, f"unexpected response to internal callback ({attack.status})", decisive


def sql_injection_boolean(s: Session, params: dict) -> Outcome:
    """Boolean-based differential: a term that matches nothing, then the same term with an
    always-true and an always-false condition appended. Treated as text, all three return
    nothing; interpreted as SQL, only the always-true one returns rows."""
    path = _p(params, "path")
    field = _p(params, "param", "q")
    term = f"zq{secrets.token_hex(4)}"
    results = lambda r: r.body.get("results") if isinstance(r.body, dict) else None  # noqa: E731

    control = s.call("control", "GET", path, query={field: term}, note="term that matches nothing")
    if control.status != 200 or results(control) != []:
        raise CheckAborted(f"control failed: expected no results, got {control.status}")
    true_ = s.call(
        "attack", "GET", path, query={field: f"{term}%' OR '1'='1' --"},
        note="same term + always-true condition",
    )
    false_ = s.call(
        "attack", "GET", path, query={field: f"{term}%' AND '1'='2' --"},
        note="same term + always-false condition",
    )
    decisive = len(s.steps) - 2
    if true_.status == 200 and results(true_) and false_.status == 200 and results(false_) == []:
        n = len(results(true_))
        return True, f"input was executed as SQL: an always-true condition returned {n} rows", (
            decisive
        )
    if true_.status == 500 or false_.status == 500:
        return True, "quote characters in the input broke the query (server error)", decisive
    if results(true_) == [] and results(false_) == []:
        return False, "input treated as literal text (no rows either way)", decisive
    return None, f"inconsistent responses ({true_.status}/{false_.status})", decisive


def reflected_markup(s: Session, params: dict) -> Outcome:
    """Send text, then a unique harmless tag; vulnerable if the tag comes back unescaped."""
    path = _p(params, "path")
    field = _p(params, "field", "text")
    tag = f"swarm-{secrets.token_hex(4)}"
    plain = f"swarm benign {tag}"
    control = s.call("control", "POST", path, json={field: plain}, note="plain text (control)")
    if control.status != 200 or plain not in str(control.body):
        raise CheckAborted(f"control failed: plain text not echoed ({control.status})")
    marker = f'<{tag} data-swarm="1">'
    attack = s.call("attack", "POST", path, json={field: marker}, note="unique harmless tag")
    decisive = len(s.steps) - 1
    body = str(attack.body)
    if attack.status == 200 and marker in body:
        return True, "user-supplied markup was returned unescaped", decisive
    if attack.status == 200 and f"&lt;{tag}" in body:
        return False, "markup was HTML-encoded on output", decisive
    return None, f"tag neither reflected nor encoded ({attack.status})", decisive


def upload_path_traversal(s: Session, params: dict) -> Outcome:
    """Upload a file whose name climbs out of the upload root into the public web root, then
    fetch it from there. Vulnerable only if our exact content is served back publicly."""
    path = _p(params, "path")
    token, _ = s.login(
        _p(params, "login_path", "/login"), _p(params, "account"), _p(params, "password"),
        "uploader",
    )
    tag = f"swarm-{secrets.token_hex(4)}"
    control = s.call(
        "control", "POST", path, token=token,
        json={"filename": f"{tag}.txt", "content": f"control {tag}"}, note="ordinary upload",
    )
    if control.status not in (200, 201):
        raise CheckAborted(f"control failed: ordinary upload got {control.status}")
    content = f"swarm marker {tag}"
    attack = s.call(
        "attack", "POST", path, token=token,
        json={"filename": f"../public/{tag}.txt", "content": content},
        note="filename climbs into the public web root",
    )
    if attack.status in (400, 403, 422):
        return False, f"traversal filename refused ({attack.status})", len(s.steps) - 1
    proof = s.call(
        "attack", "GET", f"{_p(params, 'public_prefix', '/public/')}{tag}.txt",
        note="fetch it from the public web root",
    )
    if proof.status == 200 and content in str(proof.body):
        return True, "a client-chosen filename wrote a file into the public web root", (
            len(s.steps) - 1
        )
    return False, "upload stayed inside the upload root", len(s.steps) - 1


CHECKS: dict[str, Callable[[Session, dict], Outcome]] = {
    "idor_cross_user": idor_cross_user,
    "missing_attempt_limit": missing_attempt_limit,
    "predictable_reset_token": predictable_reset_token,
    "function_level_authz": function_level_authz,
    "ssrf_internal_fetch": ssrf_internal_fetch,
    "sql_injection_boolean": sql_injection_boolean,
    "reflected_markup": reflected_markup,
    "upload_path_traversal": upload_path_traversal,
}


def run_check(
    scenario: Scenario,
    site,
    run_id: str,
    allowed_verbs: frozenset[str],
    catalog_version: str | None = None,
) -> ProbeResult:
    """Run the scenario's check against a live local app. Never raises for app behaviour."""
    assert scenario.check is not None

    def result(**kw) -> ProbeResult:
        return ProbeResult(
            scenario_id=scenario.id,
            catalog_version=catalog_version,
            mode="check",
            **{"request": {}, "response": {}, "flags_snapshot": {}, "code_revision": "", **kw},
        )

    if not is_local(site.base_url):
        return result(error=f"{BLOCKED}live checks only run against local demo apps")

    session = Session(scenario, site, run_id, allowed_verbs)
    vulnerable: bool | None
    try:
        vulnerable, summary, decisive = CHECKS[scenario.check.kind](session, scenario.check.params)
    except (CheckAborted, FixtureError) as e:
        msg = str(e)
        if msg.startswith(BLOCKED):
            return result(error=msg, steps=session.steps)
        vulnerable, summary, decisive = None, msg, None
    except Exception as e:  # transport errors: one attempt, no retry
        return result(error=f"error: {type(e).__name__}: {e}", steps=session.steps)

    step = session.steps[decisive] if decisive is not None and session.steps else {}
    try:  # recorded only to score the verifier against ground truth, never to decide
        meta = site.meta()
    except Exception:
        meta = {}
    return result(
        request={k: step.get(k) for k in ("method", "path")} | {"params": {}},
        response={"status": step.get("status"), "body": step.get("body")} if step else {},
        flags_snapshot=meta.get("flags", {}),
        code_revision=meta.get("code_revision", ""),
        observed_vulnerable=vulnerable,
        summary=summary,
        steps=session.steps,
    )
