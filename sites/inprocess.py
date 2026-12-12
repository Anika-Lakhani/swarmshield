"""Run a real demo site in-process, so the swarm can test it with nothing listening on a port.

    site = live_site("customer-a", keewano)   # SiteClient over the actual FastAPI app

Requests go through a Starlette TestClient into the real app code; the app's own events go to
`keewano` (anything with `post_events(list[Event])`) or are dropped. The base URL uses the
reserved `.localhost` name, so behaviour-based checks treat it as local.

`redeploy(site, source)` swaps in an app built from new source text (an approved code patch),
keeping the emitter and the flag settings, so a re-attack shows whether the *code* holds.
"""

import importlib
import tempfile
import types
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from attack.clients.site import SiteClient
from contracts import validate_event
from sites.common.emitter import EventEmitter

# customer_id -> app factory. A customer without an entry runs on a simulated FakeSite.
SITE_APPS = {
    "customer-a": "sites.customer_a.app:create_app",
    "customer-b": "sites.customer_b.app:create_app",
    "customer-c": "sites.customer_c.app:create_app",
}


def has_live_site(customer_id: str) -> bool:
    return customer_id in SITE_APPS


def _sender(keewano):
    def send(batch: list[dict[str, Any]]) -> dict[str, Any]:
        if keewano is None:
            return {"accepted": [e["event_id"] for e in batch], "rejected": []}
        return keewano.post_events([validate_event(e) for e in batch])

    return send


REPO_ROOT = Path(__file__).resolve().parents[1]


def _next_revision(rev: str) -> str:
    base, _, n = rev.rpartition(".")
    return f"{base}.{int(n) + 1}" if base and n.isdigit() else f"{rev}.1"


def live_site(customer_id: str, keewano=None, fallback_dir: Path | None = None) -> SiteClient:
    module, _, attr = SITE_APPS[customer_id].partition(":")
    mod = importlib.import_module(module)
    factory = getattr(mod, attr)
    fallback_dir = fallback_dir or Path(tempfile.mkdtemp(prefix=f"swarmshield-{customer_id}-"))
    emitter = EventEmitter(_sender(keewano), fallback_dir / "emit-fallback.jsonl")
    app = factory(emitter=emitter)
    base_url = f"http://{customer_id}.localhost"
    client = SiteClient(base_url, client=TestClient(app, base_url=base_url))
    client.app = app  # tests and the demo reach into app.state (e.g. to flush the emitter)
    client.customer_id = customer_id
    source_path = Path(mod.__file__).resolve()
    client.source_file = source_path.relative_to(REPO_ROOT).as_posix()
    client.original_source = client.source = source_path.read_text()
    client.patches = []  # scenario ids whose code patches are deployed
    return client


def redeploy(site: SiteClient, source: str) -> str:
    """Build the app from `source` and swap it in, as a new revision with the same flags.

    Only call this with source the original file or a patch that passed
    attack.remediate.patch.validate and a human approved: it executes that source."""
    module, _, attr = SITE_APPS[site.customer_id].partition(":")
    mod = types.ModuleType(f"{module}__deployed")
    mod.__file__ = str(REPO_ROOT / site.source_file)
    exec(compile(source, f"{site.source_file} (deployed)", "exec"), mod.__dict__)
    old = site.app
    revision = _next_revision(site.meta()["code_revision"])
    app = getattr(mod, attr)(emitter=old.state.emitter, code_revision=revision)
    app.state.flags.update(old.state.flags)  # same build config: flags are left exactly as set
    site._http = TestClient(app, base_url=site.base_url)
    site.app = app
    site.source = source
    return revision
