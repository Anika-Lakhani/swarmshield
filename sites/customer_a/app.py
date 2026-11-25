"""customer-a: a deliberately minimal e-commerce demo (accounts, password reset, cart, orders).

    uv run uvicorn sites.customer_a.app:create_app --factory --host 127.0.0.1 --port 3001

JSON API only. Every security-relevant action and its outcome is emitted as a §5.1 event
(customer_id "customer-a") through the fail-safe emitter. Fake seed data only (seed.py).

Vulnerability flags select between two builds of the *same route code*: the patched one
(flag off, the default) and a deliberately vulnerable one (flag on). The weaknesses are real
code paths, not canned responses, so the swarm has to find them the way a tester would:

    idor_orders           GET /orders/{id} skips the ownership check
    login_rate_limit_off  /login and /login/verify-otp drop the per-account attempt limiter
    weak_password_reset   reset tokens become sequential 6-digit numbers (predictable)

SAFETY: this app is intentionally vulnerable. It holds invented data only and is meant to run
in-process or bound to 127.0.0.1; never deploy it anywhere reachable.
"""

import secrets
import threading
import time
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from attack.catalog import load_flags
from sites.common.emitter import EventEmitter, http_sender
from sites.customer_a import config
from sites.customer_a.seed import (
    SCANNER_MAILBOXES,
    Order,
    User,
    build_store,
    check_password,
    hash_password,
)

PROBE_HEADER = "X-SwarmShield-Probe"
RUN_HEADER = "X-SwarmShield-Run"

FAILED_LOGIN_FLAG_THRESHOLD = 5  # consecutive failures for one account before outcome "flag"
MAX_FAILED_ATTEMPTS = 5  # patched build: further attempts are refused until the window passes
LOCKOUT_WINDOW_S = 60


class LoginBody(BaseModel):
    email: str = Field(max_length=254)
    password: str = Field(max_length=256)


class OtpBody(BaseModel):
    email: str = Field(max_length=254)
    code: str = Field(max_length=12)


class ResetRequestBody(BaseModel):
    email: str = Field(max_length=254)


class ResetConfirmBody(BaseModel):
    token: str = Field(max_length=128)
    new_password: str = Field(min_length=8, max_length=256)


class CartAddBody(BaseModel):
    product_id: str = Field(max_length=32)
    qty: int = Field(ge=1, le=99)


def create_app(emitter: EventEmitter | None = None, code_revision: str | None = None) -> FastAPI:
    revision = code_revision or config.CODE_REVISION
    emitter = emitter or EventEmitter(http_sender(config.STORE_URL), config.EMIT_FALLBACK_PATH)
    store = build_store()
    sessions: dict[str, str] = {}  # token -> user_id
    carts: dict[str, dict[str, int]] = {}  # user_id -> {product_id: qty}
    failed_logins: dict[str, int] = {}  # user_id -> consecutive failures (for event outcomes)
    attempts: dict[str, list[float]] = {}  # "<kind>:<user_id>" -> failure times (limiter)
    reset_tokens: dict[str, str] = {}  # token -> user_id (the fake "email outbox")
    outbox: dict[str, list[str]] = {}  # email -> reset tokens sent (scanner mailboxes only)
    lock = threading.Lock()
    next_order = [2000]
    next_weak_token = [482_910]  # vulnerable build: a counter, so tokens are guessable

    registry = load_flags()
    known_flags = {f.flag for f in registry if f.customer_id == config.CUSTOMER_ID}
    flags = {f.flag: f.default for f in registry if f.customer_id == config.CUSTOMER_ID}
    state = {"code_revision": revision}

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        yield
        emitter.shutdown()

    app = FastAPI(title="customer-a (demo e-commerce)", version=revision, lifespan=lifespan)
    app.state.emitter = emitter
    app.state.store = store
    app.state.flags = flags
    app.state.reset_outbox = reset_tokens  # tests read this instead of an inbox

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
        # Traffic from the swarm carries its marker headers; record it as simulated and tie it
        # to the run, so organic analysis can tell a probe from a real user.
        scenario = request.headers.get(PROBE_HEADER)
        run_id = request.headers.get(RUN_HEADER) or None
        emitter.emit(
            customer_id=config.CUSTOMER_ID,
            ts=datetime.now(UTC),
            run_id=run_id if scenario else None,
            actor="swarm_agent" if scenario else "user",
            tool="customer-a-site",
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

    def order_view(order: Order) -> dict[str, Any]:
        return {
            "order_id": order.order_id,
            "owner_user_id": order.owner_user_id,
            "items": order.items,
            "total_cents": order.total_cents,
            "shipping_city": order.shipping_city,
        }

    # --- attempt limiter (patched build) ----------------------------------------------------

    def limiter_on() -> bool:
        return not flags.get("login_rate_limit_off", False)

    def recent_failures(key: str) -> int:
        cutoff = time.monotonic() - LOCKOUT_WINDOW_S
        with lock:
            times = [t for t in attempts.get(key, []) if t > cutoff]
            attempts[key] = times
        return len(times)

    def limit_headers(key: str) -> dict[str, str]:
        if not limiter_on():
            return {}
        left = max(0, MAX_FAILED_ATTEMPTS - recent_failures(key))
        return {"X-RateLimit-Limit": str(MAX_FAILED_ATTEMPTS), "X-RateLimit-Remaining": str(left)}

    def refuse_if_locked(request: Request, key: str, event_type: str, target: str, uid: str):
        if limiter_on() and recent_failures(key) >= MAX_FAILED_ATTEMPTS:
            emit(request, event_type, target, "flag", user_id=uid, reason="rate_limited")
            return JSONResponse(
                {"detail": "too many attempts"},
                status_code=429,
                headers={**limit_headers(key), "Retry-After": str(LOCKOUT_WINDOW_S)},
            )
        return None

    def record_failure(key: str) -> None:
        with lock:
            attempts.setdefault(key, []).append(time.monotonic())

    def denied(detail: str, key: str) -> JSONResponse:
        return JSONResponse({"detail": detail}, status_code=401, headers=limit_headers(key))

    # --- metadata -------------------------------------------------------------------------

    @app.get("/revision")
    def get_revision():
        return {"customer_id": config.CUSTOMER_ID, "code_revision": state["code_revision"]}

    @app.get("/__meta")
    def meta():
        # dev-B §4a.1: current code revision and which build each flag selects. The swarm's
        # verifier never reads this to decide a verdict; it is only used to score accuracy.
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

    @app.get("/__outbox")
    def read_outbox(email: str):
        """The scanner's own mailbox (stands in for reading its email). Customer mailboxes are
        never readable here."""
        email = email.strip().lower()
        if email not in SCANNER_MAILBOXES:
            raise HTTPException(404, "no such mailbox")
        return {"email": email, "reset_tokens": list(outbox.get(email, []))}

    @app.get("/products")
    def products():
        return list(store.products.values())

    # --- accounts ---------------------------------------------------------------------------

    @app.post("/login")
    def login(body: LoginBody, request: Request):
        user = store.user_by_email(body.email)
        if user is None:
            emit(request, "auth.login", "/login", "deny", reason="unknown_account")
            return denied("invalid credentials", "login:unknown")
        key = f"login:{user.user_id}"
        if locked := refuse_if_locked(request, key, "auth.login", "/login", user.user_id):
            return locked
        if not check_password(body.password, user.salt, user.password_hash):
            record_failure(key)
            with lock:
                failed_logins[user.user_id] = failures = failed_logins.get(user.user_id, 0) + 1
            outcome = "flag" if failures >= FAILED_LOGIN_FLAG_THRESHOLD else "deny"
            emit(
                request,
                "auth.login",
                "/login",
                outcome,
                user_id=user.user_id,
                reason="bad_password",
                consecutive_failures=failures,
            )
            return denied("invalid_credentials", key)
        token = secrets.token_urlsafe(24)
        with lock:
            failed_logins.pop(user.user_id, None)
            attempts.pop(key, None)
            sessions[token] = user.user_id
        emit(
            request,
            "auth.login",
            "/login",
            "allow",
            transition="anonymous->authenticated",
            user_id=user.user_id,
        )
        return {"token": token, "user_id": user.user_id, "name": user.name}

    @app.post("/login/verify-otp")
    def verify_otp(body: OtpBody, request: Request):
        user = store.user_by_email(body.email)
        if user is None:
            emit(request, "auth.otp_verify", "/login/verify-otp", "deny", reason="unknown")
            return denied("invalid_code", "otp:unknown")
        key = f"otp:{user.user_id}"
        target = "/login/verify-otp"
        if locked := refuse_if_locked(request, key, "auth.otp_verify", target, user.user_id):
            return locked
        if not secrets.compare_digest(body.code, user.otp_code):
            record_failure(key)
            emit(request, "auth.otp_verify", target, "deny", user_id=user.user_id)
            return denied("invalid_code", key)
        with lock:
            attempts.pop(key, None)
        emit(request, "auth.otp_verify", target, "allow", user_id=user.user_id)
        return {"ok": True}

    @app.post("/logout")
    def logout(request: Request):
        user = current_user(request, "auth.logout", "/logout")
        token = request.headers["authorization"].removeprefix("Bearer ").strip()
        with lock:
            sessions.pop(token, None)
        emit(
            request,
            "auth.logout",
            "/logout",
            "allow",
            transition="authenticated->anonymous",
            user_id=user.user_id,
        )
        return {"ok": True}

    @app.get("/me")
    def me(request: Request):
        user = current_user(request, "account.view", "/me")
        return {"user_id": user.user_id, "email": user.email, "name": user.name}

    # --- password reset ----------------------------------------------------------------------

    def new_reset_token() -> str:
        if flags.get("weak_password_reset", False):
            with lock:  # VULNERABLE BUILD: sequential, so one token reveals the next
                next_weak_token[0] += 1
                return f"{next_weak_token[0]:06d}"
        return secrets.token_urlsafe(24)

    @app.post("/password-reset", status_code=202)
    def password_reset_request(body: ResetRequestBody, request: Request):
        """Same response whether or not the account exists (no enumeration). The token goes to the
        fake outbox, standing in for an email."""
        user = store.user_by_email(body.email)
        if user is None:
            emit(
                request,
                "auth.password_reset_request",
                "/password-reset",
                "flag",
                reason="unknown_account",
            )
        else:
            token = new_reset_token()
            with lock:
                reset_tokens[token] = user.user_id
                if user.email in SCANNER_MAILBOXES:
                    outbox.setdefault(user.email, []).append(token)
            emit(
                request,
                "auth.password_reset_request",
                "/password-reset",
                "allow",
                user_id=user.user_id,
            )
        return {"status": "if the account exists, a reset link was sent"}

    @app.post("/password-reset/confirm")
    def password_reset_confirm(body: ResetConfirmBody, request: Request):
        with lock:
            uid = reset_tokens.pop(body.token, None)  # single use
        if uid is None:
            emit(
                request,
                "auth.password_reset_confirm",
                "/password-reset/confirm",
                "deny",
                reason="invalid_or_used_token",
            )
            raise HTTPException(400, "invalid or expired reset token")
        user = store.users[uid]
        user.password_hash = hash_password(body.new_password, user.salt)
        with lock:  # a reset ends every session for that account
            for t in [t for t, u in sessions.items() if u == uid]:
                del sessions[t]
            failed_logins.pop(uid, None)
        emit(
            request,
            "auth.password_reset_confirm",
            "/password-reset/confirm",
            "allow",
            transition="password_old->password_new",
            user_id=uid,
        )
        return {"ok": True}

    # --- cart ----------------------------------------------------------------------------------

    @app.get("/cart")
    def get_cart(request: Request):
        user = current_user(request, "cart.view", "/cart")
        return {
            "items": [{"product_id": p, "qty": q} for p, q in carts.get(user.user_id, {}).items()]
        }

    @app.post("/cart")
    def add_to_cart(body: CartAddBody, request: Request):
        user = current_user(request, "cart.add", "/cart")
        if body.product_id not in store.products:
            emit(
                request, "cart.add", "/cart", "deny", user_id=user.user_id, reason="unknown_product"
            )
            raise HTTPException(404, "unknown product")
        with lock:
            cart = carts.setdefault(user.user_id, {})
            cart[body.product_id] = cart.get(body.product_id, 0) + body.qty
        emit(
            request,
            "cart.add",
            "/cart",
            "allow",
            user_id=user.user_id,
            product_id=body.product_id,
            qty=body.qty,
        )
        return {"items": [{"product_id": p, "qty": q} for p, q in cart.items()]}

    # --- orders --------------------------------------------------------------------------------

    @app.post("/orders", status_code=201)
    def create_order(request: Request):
        user = current_user(request, "order.create", "/orders")
        with lock:
            cart = carts.pop(user.user_id, {})
            if not cart:
                empty = True
            else:
                empty = False
                oid = str(next_order[0])
                next_order[0] += 1
                items = [
                    {"product_id": p, "qty": q, "price_cents": store.products[p]["price_cents"]}
                    for p, q in cart.items()
                ]
                order = Order(
                    oid,
                    user.user_id,
                    items,
                    sum(i["qty"] * i["price_cents"] for i in items),
                    "Springfield",
                )
                store.orders[oid] = order
        if empty:
            emit(
                request,
                "order.create",
                "/orders",
                "deny",
                user_id=user.user_id,
                reason="empty_cart",
            )
            raise HTTPException(400, "cart is empty")
        emit(
            request,
            "order.create",
            "/orders",
            "allow",
            transition="cart->order",
            user_id=user.user_id,
            order_id=oid,
        )
        return order_view(order)

    @app.get("/orders")
    def list_orders(request: Request):
        user = current_user(request, "order.list", "/orders")
        mine = [order_view(o) for o in store.orders.values() if o.owner_user_id == user.user_id]
        emit(request, "order.list", "/orders", "allow", user_id=user.user_id, count=len(mine))
        return mine

    @app.get("/orders/{order_id}")
    def get_order(order_id: str, request: Request):
        user = current_user(request, "order.access", "/orders/{id}")
        order = store.orders.get(order_id)
        # VULNERABLE BUILD (idor_orders): only existence is checked, not ownership.
        check_owner = not flags.get("idor_orders", False)
        if order is None or (check_owner and order.owner_user_id != user.user_id):
            # Same 404 for "missing" and "someone else's", so order IDs can't be probed.
            reason = "not_found" if order is None else "not_owner"
            emit(
                request,
                "order.access",
                "/orders/{id}",
                "deny",
                user_id=user.user_id,
                order_id=order_id,
                reason=reason,
            )
            raise HTTPException(404, "order not found")
        foreign = order.owner_user_id != user.user_id
        emit(
            request,
            "order.access",
            "/orders/{id}",
            "flag" if foreign else "allow",
            user_id=user.user_id,
            order_id=order_id,
            reason="cross_user_read" if foreign else None,
        )
        return order_view(order)

    return app
