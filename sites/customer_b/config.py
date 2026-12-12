"""customer-b configuration. Bump CODE_REVISION when the site's code or config changes:
it's reported on every event, on GET /revision and /__meta, and in the X-Code-Revision header.
"""

import os
from pathlib import Path

CUSTOMER_ID = "customer-b"
CODE_REVISION = "customer-b-2.3.0"

PORT = 3002
STORE_URL = os.environ.get("SWARMSHIELD_STORE_URL", "http://localhost:4000")
EMIT_FALLBACK_PATH = Path(
    os.environ.get("CUSTOMER_B_EMIT_FALLBACK", ".data/sites/customer-b/emit-fallback.jsonl")
)
