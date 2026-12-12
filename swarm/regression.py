"""The Tester's output: a standalone regression test for each proven finding.

The test replays the attack with fresh accounts and asserts the SAFE behaviour, plus one
assertion that the feature still works for its rightful user. It uses only the standard
library, so it runs in the target's own virtualenv with nothing extra installed, and it is
committed next to the fix (tests/swarmshield/test_<id>.py).

The Verifier runs it twice: it must fail on the vulnerable code (so it really catches the
bug) and pass once the fix is in.
"""

from swarm.target import Target, TargetScenario

HEADER = '''"""Regression test for {id}: {title}.

Written by SwarmShield's healer team from the proof of the attack.
Invariant: {invariant}

Run against a local server: python {path}
(set SWARMSHIELD_TARGET_URL if it isn't {base_url})
"""

import json
import os
import secrets
import unittest
import urllib.error
import urllib.parse
import urllib.request

BASE = os.environ.get("SWARMSHIELD_TARGET_URL", "{base_url}")
REGISTER, LOGIN, ME = "{register}", "{login}", "{me}"


def call(method, path, body=None, token=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(BASE + path, data=data, method=method)
    req.add_header("Content-Type", "application/json")
    req.add_header("X-SwarmShield-Probe", "{id}-regression")
    if token:
        req.add_header("Authorization", "Bearer " + token)
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            status, raw = r.status, r.read()
    except urllib.error.HTTPError as e:
        status, raw = e.code, e.read()
    try:
        return status, json.loads(raw or b"null") or {{}}
    except ValueError:
        return status, {{}}


def q(value):
    return urllib.parse.quote(value, safe="")


def account(tag):
    user, pw = "ss_%s_%s" % (tag, secrets.token_hex(3)), "Pw-" + secrets.token_hex(6)
    call("POST", REGISTER, {{"username": user, "password": pw, "email": user + "@swarm.localhost"}})
    _, body = call("POST", LOGIN, {{"username": user, "password": pw}})
    return user, pw, body.get("{token_field}")


class Test{cls}(unittest.TestCase):
'''

BODIES = {
    "bola_object_read": '''    def test_another_user_cannot_read_a_private_book(self):
        _, _, owner = account("ann")
        _, _, other = account("ben")
        title, secret = "ss-book-" + secrets.token_hex(3), "canary-" + secrets.token_hex(6)
        call("POST", "{create_path}", {{"book_title": title, "secret": secret}}, owner)
        path = "{read_path}".replace("{{title}}", q(title))
        status, body = call("GET", path, token=other)
        self.assertFalse(status == 200 and body.get("secret") == secret,
                         "another user read the private secret")
        status, body = call("GET", path, token=owner)
        self.assertEqual(body.get("secret"), secret, "the owner can still read her book")
''',
    "password_change_other": '''    def test_cannot_change_another_users_password(self):
        victim, victim_pw, _ = account("ann")
        _, _, attacker = account("ben")
        new_pw = "Pw-" + secrets.token_hex(6)
        call("PUT", "{path}".replace("{{username}}", q(victim)), {{"password": new_pw}}, attacker)
        _, body = call("POST", LOGIN, {{"username": victim, "password": new_pw}})
        self.assertFalse(body.get("{token_field}"), "the attacker's password logs in as the victim")
        _, body = call("POST", LOGIN, {{"username": victim, "password": victim_pw}})
        self.assertTrue(body.get("{token_field}"), "the victim's own password still works")

    def test_users_can_still_change_their_own_password(self):
        user, _, token = account("cal")
        new_pw = "Pw-" + secrets.token_hex(6)
        call("PUT", "{path}".replace("{{username}}", q(user)), {{"password": new_pw}}, token)
        _, body = call("POST", LOGIN, {{"username": user, "password": new_pw}})
        self.assertTrue(body.get("{token_field}"), "changing your own password still works")
''',
    "mass_assignment_admin": '''    def test_sign_up_cannot_grant_admin(self):
        user, pw = "ss_dee_" + secrets.token_hex(3), "Pw-" + secrets.token_hex(6)
        call("POST", REGISTER, {{"username": user, "password": pw,
                                 "email": user + "@swarm.localhost", "admin": True}})
        _, body = call("POST", LOGIN, {{"username": user, "password": pw}})
        token = body.get("{token_field}")
        self.assertTrue(token, "sign-up still works")
        _, me = call("GET", ME, token=token)
        is_admin = me.get("data", {{}}).get("admin")
        if is_admin:
            call("DELETE", "{delete_path}".replace("{{username}}", q(user)), token=token)
        self.assertIs(is_admin, False, "a public sign-up made itself an admin")
''',
    "sqli_path_boolean": '''    def test_lookup_treats_input_as_data(self):
        term = "ss" + secrets.token_hex(4)
        status, _ = call("GET", "{path}".replace("{{username}}", q(term + "' OR '1'='1")))
        self.assertEqual(status, 404, "an always-true SQL condition returned a user")

    def test_real_lookups_still_work(self):
        user, _, _ = account("gus")
        status, body = call("GET", "{path}".replace("{{username}}", q(user)))
        self.assertEqual(status, 200)
        self.assertIn(user, json.dumps(body))
''',
    "sensitive_field_exposure": '''    def test_no_passwords_in_response(self):
        account("eve")
        status, body = call("GET", "{path}")
        users = body.get("users", []) if status == 200 else []
        leaked = [u for u in users if isinstance(u, dict) and "{field}" in u]
        self.assertEqual(leaked, [], "the endpoint returned password fields")
''',
    "login_enumeration": '''    def test_failed_logins_look_the_same(self):
        user, _, _ = account("fay")
        a = call("POST", LOGIN, {{"username": user, "password": "wrong-" + secrets.token_hex(3)}})
        b = call("POST", LOGIN, {{"username": "ss_nobody_" + secrets.token_hex(3),
                                  "password": "wrong-" + secrets.token_hex(3)}})
        self.assertEqual((a[0], a[1].get("message")), (b[0], b[1].get("message")),
                         "the login answer reveals whether a username exists")

    def test_correct_login_still_works(self):
        user, pw, token = account("hal")
        self.assertTrue(token, "a correct login still returns a token")
''',
    "canary_in_listing": '''    def test_listing_has_no_secrets(self):
        _, _, owner = account("ivy")
        title, secret = "ss-book-" + secrets.token_hex(3), "canary-" + secrets.token_hex(6)
        call("POST", "{create_path}", {{"book_title": title, "secret": secret}}, owner)
        status, body = call("GET", "{list_path}")
        self.assertEqual(status, 200, "the listing still works")
        self.assertNotIn(secret, json.dumps(body), "a private secret is in the public listing")
''',
}

FOOTER = '''

if __name__ == "__main__":
    unittest.main()
'''


def test_path(scenario: TargetScenario) -> str:
    return f"tests/swarmshield/test_{scenario.id.lower().replace('-', '_')}.py"


def write_test(target: Target, s: TargetScenario) -> str:
    a = target.accounts
    cls = "".join(p.capitalize() for p in s.id.lower().split("-"))
    head = HEADER.format(
        id=s.id, title=s.title, invariant=s.invariant, path=test_path(s),
        base_url=target.base_url, register=a.register_path, login=a.login_path, me=a.me_path,
        token_field=a.token_field, cls=cls,
    )
    body = BODIES[s.check].format(token_field=a.token_field, **s.params)
    return head + body + FOOTER
