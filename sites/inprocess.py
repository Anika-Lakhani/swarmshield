"""Run a real demo site in-process, so the swarm can test it with nothing listening on a port.

    site = live_site("customer-a", keewano)   # SiteClient over the actual FastAPI app

Requests go through a Starlette TestClient into the real app code; the app's own events go to
`keewano` (anything with `post_events(list[Event])`) or are dropped. The base URL uses the
reserved `.localhost` name, so behaviour-based checks treat it as local.
"""

import importlib
import tempfile
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from attack.clients.site import SiteClient
from contracts import validate_event
from sites.common.emitter import EventEmitter

# customer_id -> app factory. Customers without an entry run on simulated sites only.
SITE_APPS = {
    "customer-a": "sites.customer_a.app:create_app",
    "customer-b": "sites.customer_b.app:create_app",
}


def has_live_site(customer_id: str) -> bool:
    return customer_id in SITE_APPS


def _sender(keewano):
    def send(batch: list[dict[str, Any]]) -> dict[str, Any]:
        if keewano is None:
            return {"accepted": [e["event_id"] for e in batch], "rejected": []}
        return keewano.post_events([validate_event(e) for e in batch])

    return send


def live_site(customer_id: str, keewano=None, fallback_dir: Path | None = None) -> SiteClient:
    module, _, attr = SITE_APPS[customer_id].partition(":")
    factory = getattr(importlib.import_module(module), attr)
    fallback_dir = fallback_dir or Path(tempfile.mkdtemp(prefix=f"swarmshield-{customer_id}-"))
    emitter = EventEmitter(_sender(keewano), fallback_dir / "emit-fallback.jsonl")
    app = factory(emitter=emitter)
    base_url = f"http://{customer_id}.localhost"
    client = SiteClient(base_url, client=TestClient(app, base_url=base_url))
    client.app = app  # tests and the demo reach into app.state (e.g. to flush the emitter)
    return client
