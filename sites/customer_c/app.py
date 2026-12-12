"""customer-c: a deliberately minimal CMS (public article search, comment preview, uploads).

    uv run uvicorn sites.customer_c.app:create_app --factory --host 127.0.0.1 --port 3003

Every security-relevant action is emitted as a §5.1 event (customer_id "customer-c") through
the fail-safe emitter. Fake seed data only (seed.py).

Vulnerability flags select between two builds of the same route code: patched (flag off, the
default) and deliberately vulnerable (flag on):

    unsafe_input_handling    GET /search builds its SQL by string concatenation (SQL injection)
    missing_output_encoding  /comments/preview puts the comment into HTML unescaped
    insecure_upload_path     POST /uploads lets the client's filename choose the storage path

SAFETY: search runs on a private in-memory SQLite database that is read-only once seeded, and
sqlite3 refuses stacked statements. Uploads go to an in-memory virtual filesystem, never the
real disk. Previews are returned, never rendered or executed. Invented data only; run
in-process or bound to 127.0.0.1, never deployed.
"""

import html
import posixpath
import re
import secrets
import sqlite3
import threading
import uuid
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
from pydantic import BaseModel, Field

from attack.catalog import load_flags
from sites.common.emitter import EventEmitter, http_sender
from sites.customer_c import config
from sites.customer_c.seed import PUBLIC_FILES, User, build_db, build_users, check_password

PROBE_HEADER = "X-SwarmShield-Probe"
RUN_HEADER = "X-SwarmShield-Run"
UPLOAD_ROOT = "uploads"
MAX_UPLOAD_CHARS = 10_000


class LoginBody(BaseModel):
    email: str = Field(max_length=254)
    password: str = Field(max_length=256)


class PreviewBody(BaseModel):
    text: str = Field(max_length=5000)


class UploadBody(BaseModel):
    filename: str = Field(max_length=255)
    content: str = Field(max_length=MAX_UPLOAD_CHARS)


def safe_upload_path(filename: str) -> str | None:
    """Patched build: a server-chosen name inside the upload root, keeping only a sanitised
    base name for readability. None if nothing usable is left."""
    base = re.sub(r"[^A-Za-z0-9._-]", "_", posixpath.basename(filename.replace("\\", "/")))
    base = base.lstrip(".")
    if not base:
        return None
    return f"{UPLOAD_ROOT}/{uuid.uuid4().hex[:8]}-{base}"


def create_app(emitter: EventEmitter | None = None, code_revision: str | None = None) -> FastAPI:
    revision = code_revision or config.CODE_REVISION
    emitter = emitter or EventEmitter(http_sender(config.STORE_URL), config.EMIT_FALLBACK_PATH)
    users = build_users()
    db = build_db()
    files: dict[str, str] = dict(PUBLIC_FILES)  # virtual filesystem: normalised path -> text
    sessions: dict[str, str] = {}
    lock = threading.Lock()

    registry = load_flags()
    known_flags = {f.flag for f in registry if f.customer_id == config.CUSTOMER_ID}
    flags = {f.flag: f.default for f in registry if f.customer_id == config.CUSTOMER_ID}
    state = {"code_revision": revision}

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        yield
        emitter.shutdown()

    app = FastAPI(title="customer-c (demo CMS)", version=revision, lifespan=lifespan)
    app.state.emitter = emitter
    app.state.flags = flags
    app.state.files = files

    @app.middleware("http")
    async def revision_header(request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Code-Revision"] = state["code_revision"]
        return response

    def emit(request: Request, event_type: str, target: str, outcome: str, **attrs: Any) -> None:
        scenario = request.headers.get(PROBE_HEADER)
        run_id = request.headers.get(RUN_HEADER) or None
        emitter.emit(
            customer_id=config.CUSTOMER_ID,
            ts=datetime.now(UTC),
            run_id=run_id if scenario else None,
            actor="swarm_agent" if scenario else "user",
            tool="customer-c-site",
            event_type=event_type,
            target=target,
            action=f"{request.method} {request.url.path}",
            policy_outcome=outcome,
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
        return users[uid]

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

    @app.post("/login")
    def login(body: LoginBody, request: Request):
        user = next((u for u in users.values() if u.email == body.email.strip().lower()), None)
        if user is None or not check_password(body.password, user.salt, user.password_hash):
            emit(request, "auth.login", "/login", "deny", reason="bad_credentials")
            raise HTTPException(401, "invalid_credentials")
        token = secrets.token_urlsafe(24)
        with lock:
            sessions[token] = user.user_id
        emit(request, "auth.login", "/login", "allow", user_id=user.user_id)
        return {"token": token, "user_id": user.user_id}

    # --- public search ----------------------------------------------------------------------

    def run_search(q: str) -> list[tuple]:
        if flags.get("unsafe_input_handling", False):
            # VULNERABLE BUILD: the search term is pasted into the SQL text.
            sql = (
                "SELECT id, title FROM articles WHERE status = 'published' "
                f"AND title LIKE '%{q}%' ORDER BY id"
            )
            params: tuple = ()
        else:
            sql = (
                "SELECT id, title FROM articles WHERE status = 'published' "
                "AND title LIKE ? ORDER BY id"
            )
            params = (f"%{q}%",)
        with lock:
            return db.execute(sql, params).fetchall()

    @app.get("/search")
    def search(request: Request, q: str = ""):
        q = q[:200]
        try:
            rows = run_search(q)
        except sqlite3.Error:
            emit(request, "content.search", "/search", "flag", reason="query_error")
            return JSONResponse({"error": "query_error"}, status_code=500)
        emit(request, "content.search", "/search", "allow", results=len(rows))
        return {"query": q, "results": [{"id": r[0], "title": r[1]} for r in rows]}

    # --- comment preview --------------------------------------------------------------------

    def render_comment(text: str) -> str:
        if flags.get("missing_output_encoding", False):
            body = text  # VULNERABLE BUILD: user markup goes into the page as-is
        else:
            body = html.escape(text)
        return f'<div class="comment-preview"><p>{body}</p></div>'

    def preview(text: str, request: Request) -> HTMLResponse:
        emit(request, "content.comment_preview", "/comments/preview", "allow", chars=len(text))
        return HTMLResponse(render_comment(text))

    @app.post("/comments/preview")
    def preview_post(body: PreviewBody, request: Request):
        return preview(body.text, request)

    @app.get("/comments/preview")
    def preview_get(request: Request, text: str = ""):
        return preview(text[:5000], request)

    # --- uploads ----------------------------------------------------------------------------

    def storage_path(filename: str) -> str | None:
        if flags.get("insecure_upload_path", False):
            # VULNERABLE BUILD: the client's filename is joined onto the upload root.
            return posixpath.normpath(posixpath.join(UPLOAD_ROOT, filename))
        return safe_upload_path(filename)

    @app.post("/uploads", status_code=201)
    def upload(body: UploadBody, request: Request):
        user = current_user(request, "content.upload", "/uploads")
        path = storage_path(body.filename)
        if path is None:
            emit(request, "content.upload", "/uploads", "deny", user_id=user.user_id,
                 reason="bad_filename")
            raise HTTPException(400, "unusable filename")
        outside = not path.startswith(f"{UPLOAD_ROOT}/")
        with lock:
            files[path] = body.content
        emit(
            request,
            "content.upload",
            "/uploads",
            "flag" if outside else "allow",
            user_id=user.user_id,
            reason="stored_outside_upload_root" if outside else None,
        )
        return {"stored_at": path, "bytes": len(body.content)}

    @app.get("/public/{name}")
    def public_file(name: str, request: Request):
        """The public web root. Only `public/<name>` is ever served."""
        text = files.get(f"public/{posixpath.basename(name)}")
        if text is None:
            raise HTTPException(404, "not found")
        return PlainTextResponse(text)

    return app
