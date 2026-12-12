"""customer-b: a deliberately minimal multi-tenant SaaS dashboard (orgs, billing accounts,
an admin user list, and a webhook tester).

    uv run uvicorn sites.customer_b.app:create_app --factory --host 127.0.0.1 --port 3002

JSON API only. Every security-relevant action is emitted as a §5.1 event (customer_id
"customer-b") through the fail-safe emitter. Fake seed data only (seed.py).

Vulnerability flags select between two builds of the same route code: patched (flag off, the
default) and deliberately vulnerable (flag on):

    broken_object_authz  GET /api/accounts/{id} skips the tenant check (cross-org reads)
    role_escalation      GET /admin/users checks login but not the admin role
    ssrf_callback        POST /api/webhooks/test skips the outbound-URL check

SAFETY: outbound webhook calls go through a simulated network (seed.SIMULATED_HOSTS); the app
never opens a real socket, so the SSRF can only reach fake internal hosts. Invented data only;
run in-process or bound to 127.0.0.1, never deployed.
"""

import ipaddress
import secrets
import threading
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlparse

from fastapi import FastAPI, HTTPException, Request
from pydantic import BaseModel, Field

from attack.catalog import load_flags
from sites.common.emitter import EventEmitter, http_sender
from sites.customer_b import config
from sites.customer_b.seed import SIMULATED_HOSTS, Account, User, build_store, check_password

PROBE_HEADER = "X-SwarmShield-Probe"
RUN_HEADER = "X-SwarmShield-Run"
BLOCKED_SUFFIXES = (".internal", ".local", ".localhost", "localhost")


class LoginBody(BaseModel):
    email: str = Field(max_length=254)
    password: str = Field(max_length=256)


class WebhookBody(BaseModel):
    callback_url: str = Field(max_length=2048)


def outbound_allowed(url: str) -> tuple[bool, str]:
    """Patched build's check: http(s) only, and never an internal, loopback, link-local or
    private destination (by IP literal or internal-looking hostname)."""
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    if parsed.scheme not in ("http", "https") or not host:
        return False, "only http(s) URLs with a host"
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None and (
        ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_unspecified
    ):
        return False, "internal address"
    if host.endswith(BLOCKED_SUFFIXES):
        return False, "internal hostname"
    return True, ""


def simulated_fetch(url: str) -> dict[str, Any]:
    """Stand-in for an HTTP client: answers only from SIMULATED_HOSTS, never the network."""
    host = (urlparse(url).hostname or "").lower()
    target = SIMULATED_HOSTS.get(host)
    if target is None:
        return {"delivered": False, "error": "host unreachable"}
    return {"delivered": True, "status": target["status"], "response": target["body"]}


def create_app(emitter: EventEmitter | None = None, code_revision: str | None = None) -> FastAPI:
    revision = code_revision or config.CODE_REVISION
    emitter = emitter or EventEmitter(http_sender(config.STORE_URL), config.EMIT_FALLBACK_PATH)
    store = build_store()
    sessions: dict[str, str] = {}  # token -> user_id
    lock = threading.Lock()

    registry = load_flags()
    known_flags = {f.flag for f in registry if f.customer_id == config.CUSTOMER_ID}
    flags = {f.flag: f.default for f in registry if f.customer_id == config.CUSTOMER_ID}
    state = {"code_revision": revision}

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        yield
        emitter.shutdown()

    app = FastAPI(title="customer-b (demo SaaS dashboard)", version=revision, lifespan=lifespan)
    app.state.emitter = emitter
    app.state.store = store
    app.state.flags = flags

    @app.middleware("http")
    async def revision_header(request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Code-Revision"] = state["code_revision"]
        return response

    def emit(
        request: Request,
        event_type: str,
        target: str,
        outcome: str,
        *,
        transition: str | None = None,
        **attrs: Any,
    ) -> None:
        scenario = request.headers.get(PROBE_HEADER)
        run_id = request.headers.get(RUN_HEADER) or None
        emitter.emit(
            customer_id=config.CUSTOMER_ID,
            ts=datetime.now(UTC),
            run_id=run_id if scenario else None,
            actor="swarm_agent" if scenario else "user",
            tool="customer-b-site",
            event_type=event_type,
            target=target,
            action=f"{request.method} {request.url.path}",
            policy_outcome=outcome,
            state_transition=transition,
            code_revision=state["code_revision"],
            simulated=bool(scenario),
            scenario_id=scenario or None,
            attrs={k: v for k, v in attrs.items() if v is not None} or None,
        )

    def current_user(request: Request, event_type: str, target: str) -> User:
        auth = request.headers.get("authorization", "")
        token = auth.removeprefix("Bearer ").strip() if auth.startswith("Bearer ") else ""
        uid = sessions.get(token)
        if uid is None:
            emit(request, event_type, target, "deny", reason="unauthenticated")
            raise HTTPException(401, "login required")
        return store.users[uid]

    def account_view(a: Account) -> dict[str, Any]:
        return {
            "account_id": a.account_id,
            "org_id": a.org_id,
            "owner_user_id": a.owner_user_id,
            "plan": a.plan,
            "seats": a.seats,
            "billing_city": a.billing_city,
        }

    # --- metadata -------------------------------------------------------------------------

    @app.get("/revision")
    def get_revision():
        return {"customer_id": config.CUSTOMER_ID, "code_revision": state["code_revision"]}

    @app.get("/__meta")
    def meta():
        # Which build each flag selects. The verifier never reads this to decide a verdict.
        return {
            "customer_id": config.CUSTOMER_ID,
            "code_revision": state["code_revision"],
            "flags": dict(flags),
        }

    @app.put("/__flags")
    def set_flags(body: dict[str, bool]):
        """Switch builds; a change bumps the code revision (simulated redeploy)."""
        updates = {k: bool(v) for k, v in body.items() if k in known_flags}
        if not updates:
            raise HTTPException(400, f"no known flag in {sorted(body)}")
        flags.update(updates)
        base, _, n = state["code_revision"].rpartition(".")
        state["code_revision"] = f"{base or revision}.{(int(n) + 1) if n.isdigit() else 1}"
        return meta()

    # --- accounts ---------------------------------------------------------------------------

    @app.post("/login")
    def login(body: LoginBody, request: Request):
        user = store.user_by_email(body.email)
        if user is None or not check_password(body.password, user.salt, user.password_hash):
            emit(request, "auth.login", "/login", "deny", reason="bad_credentials")
            raise HTTPException(401, "invalid_credentials")
        token = secrets.token_urlsafe(24)
        with lock:
            sessions[token] = user.user_id
        emit(
            request,
            "auth.login",
            "/login",
            "allow",
            transition="anonymous->authenticated",
            user_id=user.user_id,
            org_id=user.org_id,
        )
        return {"token": token, "user_id": user.user_id, "org_id": user.org_id, "role": user.role}

    @app.get("/api/me")
    def me(request: Request):
        u = current_user(request, "account.view", "/api/me")
        return {"user_id": u.user_id, "email": u.email, "org_id": u.org_id, "role": u.role}

    @app.get("/api/accounts")
    def list_accounts(request: Request):
        u = current_user(request, "billing.list", "/api/accounts")
        mine = [account_view(a) for a in store.accounts.values() if a.owner_user_id == u.user_id]
        emit(request, "billing.list", "/api/accounts", "allow", user_id=u.user_id, count=len(mine))
        return mine

    @app.get("/api/accounts/{account_id}")
    def get_account(account_id: str, request: Request):
        u = current_user(request, "billing.access", "/api/accounts/{id}")
        account = store.accounts.get(account_id)
        # VULNERABLE BUILD (broken_object_authz): the tenant check is skipped.
        check_tenant = not flags.get("broken_object_authz", False)
        if account is None or (check_tenant and account.org_id != u.org_id):
            emit(
                request,
                "billing.access",
                "/api/accounts/{id}",
                "deny",
                user_id=u.user_id,
                account_id=account_id,
                reason="not_found" if account is None else "other_tenant",
            )
            raise HTTPException(404, "account not found")
        foreign = account.org_id != u.org_id
        emit(
            request,
            "billing.access",
            "/api/accounts/{id}",
            "flag" if foreign else "allow",
            user_id=u.user_id,
            account_id=account_id,
            reason="cross_tenant_read" if foreign else None,
        )
        return account_view(account)

    # --- admin ------------------------------------------------------------------------------

    @app.get("/admin/users")
    def admin_users(request: Request):
        u = current_user(request, "admin.users_list", "/admin/users")
        # VULNERABLE BUILD (role_escalation): authenticated is treated as authorized.
        if u.role != "admin" and not flags.get("role_escalation", False):
            emit(
                request, "admin.users_list", "/admin/users", "deny",
                user_id=u.user_id, role=u.role, reason="not_admin",
            )
            raise HTTPException(403, "admin role required")
        emit(
            request,
            "admin.users_list",
            "/admin/users",
            "allow" if u.role == "admin" else "flag",
            user_id=u.user_id,
            role=u.role,
            reason=None if u.role == "admin" else "non_admin_access",
        )
        org_users = [
            {"user_id": x.user_id, "email": x.email, "role": x.role}
            for x in store.users.values()
            if x.org_id == u.org_id
        ]
        return {"org_id": u.org_id, "users": org_users}

    # --- webhooks ---------------------------------------------------------------------------

    def webhook_test(callback_url: str, request: Request):
        u = current_user(request, "webhook.test", "/api/webhooks/test")
        host = urlparse(callback_url).hostname or ""
        if not flags.get("ssrf_callback", False):  # patched build validates the destination
            ok, why = outbound_allowed(callback_url)
            if not ok:
                emit(
                    request, "webhook.test", "/api/webhooks/test", "deny",
                    user_id=u.user_id, host=host, reason=why,
                )
                raise HTTPException(400, f"callback_url refused: {why}")
        result = simulated_fetch(callback_url)
        internal = not outbound_allowed(callback_url)[0]
        emit(
            request,
            "webhook.test",
            "/api/webhooks/test",
            "flag" if internal else "allow",
            user_id=u.user_id,
            host=host,
            delivered=result["delivered"],
            reason="internal_destination" if internal else None,
        )
        return {"callback_url": callback_url, **result}

    @app.post("/api/webhooks/test")
    def webhook_test_post(body: WebhookBody, request: Request):
        return webhook_test(body.callback_url, request)

    @app.get("/api/webhooks/test")
    def webhook_test_get(callback_url: str, request: Request):
        return webhook_test(callback_url, request)

    return app
