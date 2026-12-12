"""Reference fixes per target, keyed by scenario id."""

from swarm.fixes import vampi

REFERENCE_FIXES: dict[str, dict[str, str]] = {"vampi": vampi.FIXES}
