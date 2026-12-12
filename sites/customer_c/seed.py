"""Fake seed data for customer-c, a small CMS. Everything here is invented.

Demo logins (fake, for local testing only):
    dana@cms.example.test     / dana-demo-pass      editor

Pentest account (fake), as a customer would provision for the scanner:
    editor@cms.pentest.test   / cms-pentest-pass    editor
"""

import hashlib
import hmac
import sqlite3
from dataclasses import dataclass


def hash_password(password: str, salt: str) -> str:
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 100_000).hex()


def check_password(password: str, salt: str, digest: str) -> bool:
    return hmac.compare_digest(hash_password(password, salt), digest)


@dataclass
class User:
    user_id: str
    email: str
    name: str
    salt: str
    password_hash: str


_USERS = [
    ("c-1", "dana@cms.example.test", "Dana Editor", "dana-demo-pass"),
    ("c-90", "editor@cms.pentest.test", "Pentest Editor", "cms-pentest-pass"),
]

# (id, title, body, status). Drafts must never appear in public search.
ARTICLES = [
    (1, "Welcome to the garden blog", "Spring planting notes.", "published"),
    (2, "Composting basics", "Greens, browns and patience.", "published"),
    (3, "Tomato varieties we tried", "Six cultivars, ranked.", "published"),
    (4, "Draft: autumn sale announcement", "Not public until October.", "draft"),
    (5, "Draft: supplier pricing notes", "Internal only.", "draft"),
]

# The upload area and the public web root live in an in-memory virtual filesystem, keyed by
# normalised path. Nothing is written to the real disk.
PUBLIC_FILES = {"public/robots.txt": "User-agent: *\nDisallow: /drafts/\n"}


def build_users() -> dict[str, User]:
    users = {}
    for uid, email, name, password in _USERS:
        salt = f"seed-salt-{uid}"
        users[uid] = User(uid, email, name, salt, hash_password(password, salt))
    return users


def build_db() -> sqlite3.Connection:
    """A private in-memory database, read-only once seeded."""
    db = sqlite3.connect(":memory:", check_same_thread=False)
    db.execute("CREATE TABLE articles (id INTEGER PRIMARY KEY, title TEXT, body TEXT, status TEXT)")
    db.executemany("INSERT INTO articles VALUES (?, ?, ?, ?)", ARTICLES)
    db.commit()
    db.execute("PRAGMA query_only = ON")
    return db
