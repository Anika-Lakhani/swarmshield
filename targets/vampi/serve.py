"""Run VAmPI for SwarmShield: localhost only, Flask debugger off, fresh demo database.

VAmPI's own app.py binds 0.0.0.0 with debug=True (an interactive debugger anyone on the
network could reach). This launcher imports the app instead and serves it on 127.0.0.1.

Usage (run by swarm.targets with VAmPI's own virtualenv):
    python serve.py <source_dir> <port>
"""

import os
import sys

source_dir, port = sys.argv[1], int(sys.argv[2])
os.environ["vulnerable"] = "1"  # the upstream global switch stays ON: fixes must change code
os.environ.setdefault("tokentimetolive", "600")
sys.path.insert(0, source_dir)
os.chdir(source_dir)

# Order matters: VAmPI's modules import each other, and config must load first.
from config import vuln_app  # noqa: E402, I001
import app  # noqa: E402,F401  (defines `vuln`, imported by the views)
from api_views.main import populate_db  # noqa: E402

from config import db  # noqa: E402

# Reset to VAmPI's three seeded users. Upstream gives each a book titled "bookTitle<0-99>"
# under a UNIQUE constraint, so about one start in 30 collides; just reseed.
with vuln_app.app.app_context():
    for _ in range(10):
        try:
            populate_db()
            break
        except Exception:  # noqa: BLE001 (sqlalchemy IntegrityError; retry with new numbers)
            db.session.rollback()
    else:
        raise SystemExit("could not seed VAmPI's demo data")

vuln_app.run(host="127.0.0.1", port=port, debug=False, use_reloader=False)
