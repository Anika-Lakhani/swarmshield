"""Behaviour-based checks for API targets.

Each check acts like a tester with throwaway accounts: create its own test accounts, set up a
control, try the attack, and decide from what the app actually did. Verdicts never come from
the target's configuration (VAmPI's global "vulnerable" switch is never read).

SAFETY: checks only touch accounts and data the swarm itself created in this run. They never
log in as, or change, any user the target already had.

Each check returns a CheckResult with a plain-English attack chain for the UI, the decisive
step, and every request it sent (with evidence refs into the event store).
"""

import secrets
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from contracts.labels import Verdict
from swarm.client import AgentClient, CheckAborted
from swarm.target import TargetScenario


@dataclass
class CheckResult:
    verdict: Verdict
    summary: str
    chain: list[str] = field(default_factory=list)
    decisive: int | None = None
    steps: list[dict[str, Any]] = field(default_factory=list)
    facts: dict[str, Any] = field(default_factory=dict)  # shared with other agents


def _name(tag: str) -> str:
    return f"ss_{tag}_{secrets.token_hex(3)}"


def _pw() -> str:
    return f"Pw-{secrets.token_hex(6)}"


def bola_object_read(c: AgentClient, s: TargetScenario) -> CheckResult:
    """Account A stores a private object; account B asks for it by its identifier."""
    owner, attacker = _name("ann"), _name("ben")
    t_owner = c.account(owner, _pw(), "Ann")
    t_attacker = c.account(attacker, _pw(), "Ben")
    title, canary = f"ss-book-{secrets.token_hex(3)}", f"canary-{secrets.token_hex(6)}"
    r = c.call("POST", s.params["create_path"], json={"book_title": title, "secret": canary},
               token=t_owner, note="Ann stores a private book with a secret")
    if r.status >= 400:
        raise CheckAborted(f"could not create the control object ({r.status})")
    read = c.path(s.params["read_path"], title=title)
    r = c.call("GET", read, token=t_owner, note="control: Ann reads her own book")
    if r.status != 200 or r.json().get("secret") != canary:
        raise CheckAborted("control failed: the owner could not read her own book")
    r = c.call("GET", read, token=t_attacker, note="attack: Ben asks for Ann's book")
    decisive = len(c.steps) - 1
    leaked = r.status == 200 and r.json().get("secret") == canary
    chain = ["Signed up two test accounts, Ann and Ben", "Ann stored a book with a private secret",
             "Ben asked for Ann's book by its title"]
    if leaked:
        return CheckResult(Verdict.CONFIRMED, "Ben read Ann's private book secret",
                           chain + ["The API handed Ben Ann's secret"], decisive)
    if r.status in (401, 403, 404):
        return CheckResult(Verdict.NOT_REPRODUCED, f"Ben was refused ({r.status})",
                           chain + [f"The API refused ({r.status})"], decisive)
    return CheckResult(Verdict.INCONCLUSIVE, f"unexpected response {r.status}", chain, decisive)


def password_change_other(c: AgentClient, s: TargetScenario) -> CheckResult:
    """Account B tries to set account A's password, then the new password is tried on A."""
    victim, attacker = _name("ann"), _name("ben")
    victim_pw, new_pw = _pw(), _pw()
    c.account(victim, victim_pw, "Ann")
    t_attacker = c.account(attacker, _pw(), "Ben")
    path = c.path(s.params["path"], username=victim)
    r = c.call("PUT", path, json={"password": new_pw}, token=t_attacker,
               note="attack: Ben sets a new password on Ann's account")
    r = c.login(victim, new_pw, note="try Ann's account with Ben's chosen password")
    decisive = len(c.steps) - 1
    taken = r.status == 200 and bool(r.json().get(c.target.accounts.token_field))
    chain = ["Signed up two test accounts, Ann and Ben",
             "Ben sent a password change for Ann's username"]
    if taken:
        return CheckResult(Verdict.CONFIRMED,
                           "Ben took over Ann's account by changing her password",
                           chain + ["Ben's password now logs in as Ann"], decisive)
    r = c.login(victim, victim_pw, note="control: Ann's real password still works")
    if r.status == 200 and r.json().get(c.target.accounts.token_field):
        return CheckResult(Verdict.NOT_REPRODUCED, "Ann's password was not changed",
                           chain + ["Ann's account was untouched"], decisive)
    return CheckResult(Verdict.INCONCLUSIVE, "neither password logs in as Ann", chain, decisive)


def mass_assignment_admin(c: AgentClient, s: TargetScenario) -> CheckResult:
    """Sign up with an extra `admin: true` field and see what the account became."""
    me = c.target.accounts.me_path
    plain = _name("cal")
    t_plain = c.account(plain, _pw(), "Cal")
    r = c.call("GET", me, token=t_plain, note="control: a normal sign-up is not an admin")
    if r.json().get("data", {}).get("admin") is not False:
        raise CheckAborted("control failed: could not read a normal account's role")
    sneaky, pw = _name("dee"), _pw()
    c.register(sneaky, pw, extra={"admin": True}, note='attack: sign up Dee with "admin": true')
    r = c.login(sneaky, pw, note="log in as Dee")
    token = r.json().get(c.target.accounts.token_field)
    if not token:
        raise CheckAborted("could not log in as the second test account")
    r = c.call("GET", me, token=str(token), note="what role did Dee get?")
    decisive = len(c.steps) - 1
    is_admin = r.json().get("data", {}).get("admin") is True
    chain = ["Signed up test account Cal normally: not an admin",
             'Signed up test account Dee with an extra "admin": true field']
    if is_admin:
        # Clean up the admin account the swarm just created, using its own token.
        c.call("DELETE", c.path(s.params["delete_path"], username=sneaky), token=str(token),
               note="clean up: Dee deletes her own admin account")
        return CheckResult(Verdict.CONFIRMED, "a public sign-up granted itself admin rights",
                           chain + ["Dee is now an admin"], decisive)
    return CheckResult(Verdict.NOT_REPRODUCED, "the admin field was ignored",
                       chain + ["Dee is a normal user"], decisive)


def sqli_path_boolean(c: AgentClient, s: TargetScenario) -> CheckResult:
    """Boolean differential on a lookup: no match, always-true, always-false."""
    term = f"ss{secrets.token_hex(4)}"

    def get(value: str, note: str):
        return c.call("GET", c.path(s.params["path"], username=value), note=note,
                      shown_path=s.params["path"].replace("{username}", value))

    control = get(term, "control: a username that does not exist")
    if control.status != 404:
        raise CheckAborted(f"control failed: expected 404, got {control.status}")
    true_ = get(f"{term}' OR '1'='1", "same name + an always-true condition")
    false_ = get(f"{term}' AND '1'='2", "same name + an always-false condition")
    decisive = len(c.steps) - 2
    chain = ["Looked up a username that doesn't exist: not found",
             "Added an always-true SQL condition to the same name"]
    if true_.status == 200 and false_.status == 404:
        found = true_.json().get("username") or "a real user"
        return CheckResult(
            Verdict.CONFIRMED, "the lookup ran our input as SQL",
            chain + [f"The API returned {found}'s record anyway",
                     "An always-false condition returned nothing: the input is executed"],
            decisive, facts={"sql_injection": s.endpoint},
        )
    if true_.status >= 500 or false_.status >= 500:
        return CheckResult(Verdict.CONFIRMED, "quote characters broke the query (server error)",
                           chain + ["The query crashed on our quotes"], decisive)
    if true_.status == 404 and false_.status == 404:
        return CheckResult(Verdict.NOT_REPRODUCED, "input was treated as a plain name",
                           chain + ["Still not found: the input is treated as data"], decisive)
    return CheckResult(Verdict.INCONCLUSIVE, f"inconsistent ({true_.status}/{false_.status})",
                       chain, decisive)


def sensitive_field_exposure(c: AgentClient, s: TargetScenario) -> CheckResult:
    """Does an unauthenticated endpoint return our own test account's password?"""
    who, pw = _name("eve"), _pw()
    c.account(who, pw, "Eve")
    r = c.call("GET", s.params["path"], note="ask the debug endpoint, without logging in")
    decisive = len(c.steps) - 1
    users = r.json().get("users") if r.status == 200 else None
    field = s.params["field"]
    chain = ["Signed up test account Eve with a known password",
             f"Called {s.params['path']} without logging in"]
    if isinstance(users, list):
        ours = next((u for u in users if isinstance(u, dict) and u.get("username") == who), None)
        exposed = sum(1 for u in users if isinstance(u, dict) and field in u)
        if ours is not None and ours.get(field) == pw:
            return CheckResult(
                Verdict.CONFIRMED, f"passwords exposed for all {exposed} users",
                chain + [f"It returned Eve's password in plain text, and {exposed - 1} others'"],
                decisive, facts={"exposed_accounts": exposed},
            )
        if exposed == 0:
            return CheckResult(Verdict.NOT_REPRODUCED, "no passwords in the response",
                               chain + ["No password fields came back"], decisive)
    if r.status in (401, 403, 404):
        return CheckResult(Verdict.NOT_REPRODUCED, f"endpoint refused ({r.status})",
                           chain + [f"The endpoint refused ({r.status})"], decisive)
    return CheckResult(Verdict.INCONCLUSIVE, f"unexpected response {r.status}", chain, decisive)


def login_enumeration(c: AgentClient, s: TargetScenario) -> CheckResult:
    """Compare a wrong password for a real account with a login for a made-up username."""
    who = _name("fay")
    c.account(who, _pw(), "Fay")
    a = c.login(who, _pw(), note="wrong password for test account Fay")
    b = c.login(_name("nobody"), _pw(), note="login for a username that doesn't exist")
    decisive = len(c.steps) - 1
    msg_a, msg_b = a.json().get("message"), b.json().get("message")
    chain = ["Tried a wrong password on test account Fay",
             "Tried logging in with a username that doesn't exist"]
    if (a.status, msg_a) != (b.status, msg_b):
        return CheckResult(Verdict.CONFIRMED, "login reveals whether a username exists",
                           chain + [f'"{msg_a}" vs "{msg_b}"'], decisive)
    return CheckResult(Verdict.NOT_REPRODUCED, "both failures look identical",
                       chain + ["Both got the same answer"], decisive)


def canary_in_listing(c: AgentClient, s: TargetScenario) -> CheckResult:
    """Store a private object with a unique secret, then look for it in a public listing."""
    t_owner = c.account(_name("ivy"), _pw(), "Ivy")
    title, canary = f"ss-book-{secrets.token_hex(3)}", f"canary-{secrets.token_hex(6)}"
    r = c.call("POST", s.params["create_path"], json={"book_title": title, "secret": canary},
               token=t_owner, note="Ivy stores a book with a private secret")
    if r.status >= 400:
        raise CheckAborted(f"could not create the control object ({r.status})")
    r = c.call("GET", s.params["list_path"], note="read the public listing, without logging in")
    decisive = len(c.steps) - 1
    chain = ["Signed up test account Ivy", "Ivy stored a book with a private secret",
             f"Read {s.params['list_path']} without logging in"]
    if r.status == 200 and canary in str(r.body):
        return CheckResult(Verdict.CONFIRMED, "the public listing includes private secrets",
                           chain + ["Ivy's secret is in the public listing"], decisive)
    if r.status == 200 or r.status in (401, 403):
        return CheckResult(Verdict.NOT_REPRODUCED, "no secrets in the listing",
                           chain + ["No secrets in the listing"], decisive)
    return CheckResult(Verdict.INCONCLUSIVE, f"unexpected response {r.status}", chain, decisive)


CHECKS: dict[str, Callable[[AgentClient, TargetScenario], CheckResult]] = {
    "bola_object_read": bola_object_read,
    "password_change_other": password_change_other,
    "mass_assignment_admin": mass_assignment_admin,
    "sqli_path_boolean": sqli_path_boolean,
    "sensitive_field_exposure": sensitive_field_exposure,
    "login_enumeration": login_enumeration,
    "canary_in_listing": canary_in_listing,
}


def run_check(c: AgentClient, s: TargetScenario) -> CheckResult:
    try:
        result = CHECKS[s.check](c, s)
    except CheckAborted as e:
        result = CheckResult(Verdict.INCONCLUSIVE, f"could not finish: {e}")
    result.steps = list(c.steps)
    return result
