"""What every agent uses to talk to the target: a guarded, logged HTTP client.

Guardrails enforced here, in code, not in any prompt:
- localhost only;
- only the target's allowed verbs, never an out-of-scope path;
- a request cap per check and a shared budget per mission;
- every request carries the SwarmShield marker headers and is logged with its agent;
- secrets (passwords, tokens) are redacted from everything stored or shown.
"""

import threading
import time
from typing import Any
from urllib.parse import quote

import httpx

from attack.engine.checks import is_local
from swarm.log import SwarmLog
from swarm.target import Target

MARKER = "X-SwarmShield-Probe"
RUN = "X-SwarmShield-Run"
AGENT = "X-SwarmShield-Agent"
SECRET_KEYS = {"password", "auth_token", "token", "secret"}
REDACTED = "•••"


class CheckAborted(Exception):
    """A check could not reach a verdict (budget, scope, unexpected response)."""


class BudgetExceeded(CheckAborted):
    pass


class Budget:
    """Shared by every agent in a mission; thread-safe."""

    def __init__(self, max_requests: int, max_seconds: float):
        self.max_requests = max_requests
        self.deadline = time.monotonic() + max_seconds
        self.used = 0
        self._lock = threading.Lock()

    def take(self) -> None:
        with self._lock:
            if self.used >= self.max_requests:
                raise BudgetExceeded(f"mission budget of {self.max_requests} requests used up")
            if time.monotonic() > self.deadline:
                raise BudgetExceeded("mission time budget used up")
            self.used += 1


def redact(value: Any, keep: frozenset[str] = frozenset()) -> Any:
    if isinstance(value, dict):
        return {
            k: (REDACTED if k.lower() in SECRET_KEYS and k not in keep else redact(v, keep))
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [redact(v, keep) for v in value]
    return value


def _excerpt(body: Any) -> Any:
    body = redact(body)
    if isinstance(body, str):
        return body[:300]
    if isinstance(body, list):
        return body[:6]
    return body


class Response:
    def __init__(self, status: int, body: Any):
        self.status = status
        self.body = body

    def json(self) -> dict[str, Any]:
        return self.body if isinstance(self.body, dict) else {}


class AgentClient:
    """One agent working one scenario: sends marked requests and records each step."""

    def __init__(
        self,
        target: Target,
        log: SwarmLog,
        budget: Budget,
        agent: str,
        scenario_id: str,
        http: httpx.Client | None = None,
        pace: float = 0.0,
    ):
        if not is_local(target.base_url):
            raise CheckAborted("refusing to attack a non-local target")
        self.target = target
        self.log = log
        self.budget = budget
        self.agent = agent
        self.scenario_id = scenario_id
        self.pace = pace
        self._http = http or httpx.Client(base_url=target.base_url, timeout=5.0)
        self.steps: list[dict[str, Any]] = []

    @staticmethod
    def path(template: str, **values: str) -> str:
        """Fill a path template, URL-encoding each value (quotes, spaces, slashes)."""
        out = template
        for k, v in values.items():
            out = out.replace("{" + k + "}", quote(v, safe=""))
        return out

    def call(
        self,
        method: str,
        path: str,
        *,
        json: dict[str, Any] | None = None,
        token: str | None = None,
        note: str = "",
        shown_path: str | None = None,
    ) -> Response:
        method = method.upper()
        if method not in self.target.allowed_verbs:
            raise CheckAborted(f"verb {method} is not allowed on this target")
        bare = path.split("?", 1)[0]
        if bare in self.target.out_of_scope:
            raise CheckAborted(f"{bare} is out of scope")
        if len(self.steps) >= self.target.budget.requests_per_check:
            raise CheckAborted(f"request cap of {self.target.budget.requests_per_check} reached")
        self.budget.take()
        if self.pace:
            time.sleep(self.pace)
        headers = {MARKER: self.scenario_id, RUN: self.log.run_id, AGENT: self.agent}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        r = self._http.request(method, path, headers=headers, json=json)
        try:
            body: Any = r.json()
        except ValueError:
            body = r.text
        shown = shown_path or path
        ref = self.log.probe(
            self.agent, self.scenario_id, method, shown, r.status_code, note,
            request={"method": method, "path": shown, "json": redact(json)},
            response={"status": r.status_code, "body": _excerpt(body)},
        )
        self.steps.append(
            {"agent": self.agent, "method": method, "path": shown, "status": r.status_code,
             "note": note, "body": _excerpt(body), "evidence_ref": ref}
        )
        return Response(r.status_code, body)

    # --- the swarm's own test accounts -------------------------------------------------------

    def register(self, username: str, password: str, *, extra: dict[str, Any] | None = None,
                 note: str = "") -> Response:
        a = self.target.accounts
        body = {"username": username, "password": password,
                "email": f"{username}@swarm.localhost", **(extra or {})}
        return self.call("POST", a.register_path, json=body,
                         note=note or f"sign up test account {username}")

    def login(self, username: str, password: str, note: str = "") -> Response:
        return self.call("POST", self.target.accounts.login_path,
                         json={"username": username, "password": password},
                         note=note or f"log in as {username}")

    def account(self, username: str, password: str, who: str) -> str:
        """Register and log in one of the swarm's own test accounts; returns its token."""
        r = self.register(username, password, note=f"sign up test account {who}")
        if r.status >= 400:
            raise CheckAborted(f"could not create test account {who} ({r.status})")
        r = self.login(username, password, note=f"log in as test account {who}")
        token = r.json().get(self.target.accounts.token_field)
        if r.status != 200 or not token:
            raise CheckAborted(f"could not log in as test account {who} ({r.status})")
        return str(token)
