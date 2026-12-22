"""
libinjection-based SQL injection detector.

Uses the widely-deployed libinjection C library (via pylibinjection bindings).
No training needed; deterministic fingerprint matching.
"""

import pylibinjection


class LibinjectionDetector:
    """Wraps pylibinjection.detect_sqli()."""

    def train(self, benign_sqls: list[str]):
        pass  # no training needed

    def detect(self, sql: str) -> bool:
        """Returns True if libinjection flags the input as SQLi."""
        result = pylibinjection.detect_sqli(sql.encode("utf-8", errors="replace"))
        return bool(result.get("sqli", False))

    @property
    def name(self) -> str:
        return "libinjection"

    @property
    def needs_training(self) -> bool:
        return False
