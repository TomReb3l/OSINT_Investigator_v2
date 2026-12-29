"""Run the full test suite faster in CI / local builds.

The suite creates and logs in many throwaway users. Production password
hashing uses PBKDF2-HMAC-SHA256 with 600,000 iterations (app/auth.py) and
encrypted backups use the same cost (app/backup.py); repeating that cost
hundreds of times dominates CI time (measured locally: ~201s -> ~87s for
511 tests) and pushed the macOS job past 15 minutes.

This runner lowers the iteration count *in this test process only*. It
does not change any production default, stored hash format, or code path:
hash/verify and backup encrypt/decrypt logic run exactly as in production,
just with a cheaper KDF cost for disposable test data. A regression test
(tests/test_sprint3110.py) pins both production defaults at 600,000.

Usage: python tools/run_ci_tests.py [unittest discover args...]
"""
from __future__ import annotations

import os
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

# Cheap but non-trivial cost for disposable test credentials only.
TEST_PBKDF2_ITERATIONS = int(os.environ.get("OSINT_TEST_PBKDF2_ITERATIONS", "1000"))


def apply_test_hashing_cost() -> None:
    """Lower PBKDF2 cost in this process only; defaults stay 600,000."""
    from app import auth, backup

    auth.ITERATIONS = TEST_PBKDF2_ITERATIONS
    backup.PBKDF2_ITERATIONS = TEST_PBKDF2_ITERATIONS


def main(argv: list[str] | None = None) -> int:
    os.environ.setdefault("MONITORING_SCHEDULER", "false")
    os.environ.setdefault("OSINT_LIST_DOWNLOADS", "false")
    apply_test_hashing_cost()
    os.chdir(ROOT)
    loader = unittest.TestLoader()
    # Same import mode as `python -m unittest discover -s tests`.
    suite = loader.discover("tests")
    result = unittest.TextTestRunner(verbosity=1).run(suite)
    for test, reason in result.skipped:
        print(f"SKIPPED: {test.id()} — {reason}", flush=True)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
