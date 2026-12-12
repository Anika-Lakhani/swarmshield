"""Fake seed data for customer-b, a multi-tenant SaaS dashboard. Everything here is invented.

Two tenant orgs share the app. Demo logins (fake, for local testing only):
    ada@alpha.example.test   / ada-demo-pass     admin, org-alpha
    ben@alpha.example.test   / ben-demo-pass     member, org-alpha
    cy@bravo.example.test    / cy-demo-pass      admin, org-bravo

Pentest accounts (fake), one ordinary member in each org, as a customer would provision:
    member@alpha.pentest.test / alpha-pentest-pass   member, org-alpha
    member@bravo.pentest.test / bravo-pentest-pass   member, org-bravo, owns account acc-2090
"""

import hashlib
import hmac
from dataclasses import dataclass, field


def hash_password(password: str, salt: str) -> str:
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 100_000).hex()


def check_password(password: str, salt: str, digest: str) -> bool:
    return hmac.compare_digest(hash_password(password, salt), digest)


@dataclass
class User:
    user_id: str
    email: str
    name: str
    org_id: str
    role: str  # admin | member
    salt: str
    password_hash: str


@dataclass
class Account:
    """A billing account inside a tenant org."""

    account_id: str
    org_id: str
    owner_user_id: str
    plan: str
    seats: int
    billing_city: str


@dataclass
class Store:
    users: dict[str, User] = field(default_factory=dict)
    accounts: dict[str, Account] = field(default_factory=dict)

    def user_by_email(self, email: str) -> User | None:
        email = email.strip().lower()
        return next((u for u in self.users.values() if u.email == email), None)


_USERS = [
    ("b-1", "ada@alpha.example.test", "Ada Alpha", "org-alpha", "admin", "ada-demo-pass"),
    ("b-2", "ben@alpha.example.test", "Ben Alpha", "org-alpha", "member", "ben-demo-pass"),
    ("b-3", "cy@bravo.example.test", "Cy Bravo", "org-bravo", "admin", "cy-demo-pass"),
    ("b-90", "member@alpha.pentest.test", "Pentest Alpha", "org-alpha", "member",
     "alpha-pentest-pass"),
    ("b-91", "member@bravo.pentest.test", "Pentest Bravo", "org-bravo", "member",
     "bravo-pentest-pass"),
]

_ACCOUNTS = [
    ("acc-2001", "org-alpha", "b-1", "enterprise", 40, "Springfield"),
    ("acc-2002", "org-alpha", "b-2", "team", 8, "Springfield"),
    ("acc-2003", "org-bravo", "b-3", "enterprise", 25, "Shelbyville"),
    ("acc-2090", "org-bravo", "b-91", "starter", 2, "Testville"),
]


def build_store() -> Store:
    store = Store()
    for uid, email, name, org, role, password in _USERS:
        salt = f"seed-salt-{uid}"
        store.users[uid] = User(uid, email, name, org, role, salt, hash_password(password, salt))
    for aid, org, owner, plan, seats, city in _ACCOUNTS:
        store.accounts[aid] = Account(aid, org, owner, plan, seats, city)
    return store


# The app's outbound HTTP goes through this simulated network, never a real socket. Hosts not
# listed here are unreachable. Internal hosts hold fake secrets so an SSRF has something to
# expose; nothing on the real machine or network is ever contacted.
SIMULATED_HOSTS: dict[str, dict] = {
    "hooks.partner.test": {"status": 200, "body": {"received": True}},
    "169.254.169.254": {
        "status": 200,
        "body": {"instance-id": "i-0fake0demo", "iam-role": "demo-app-role",
                 "token": "FAKE-METADATA-TOKEN-not-a-secret"},
    },
    "admin.internal": {"status": 200, "body": {"internal_admin_console": True}},
}
