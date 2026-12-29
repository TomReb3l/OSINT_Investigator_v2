#!/usr/bin/env python3
"""Unified local build for OSINT Investigator (Windows / macOS / Linux).

Same command on all three operating systems:

    python build.py            # build + package into dist/
    python build.py --no-deps  # skip pip install (deps already present)

Produces in dist/:
    OSINT-Investigator-v<version>-windows.zip   (on Windows)
    OSINT-Investigator-v<version>-macos.zip     (on macOS, .app + binary)
    OSINT-Investigator-v<version>-linux.tar.gz  (on Linux)
plus SHA256SUMS covering the produced archive.

PyInstaller cannot cross-compile: run this on each target OS (or use the
GitHub Actions workflow, which builds all three). Binaries are unsigned;
see BUILD.md for SmartScreen/Gatekeeper notes.
"""
from __future__ import annotations

import argparse
import platform
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
from app.paths import VERSION  # noqa: E402

PYINSTALLER = "pyinstaller==6.11.1"


def run(cmd: list[str]) -> None:
    print("+", " ".join(cmd), flush=True)
    subprocess.run(cmd, cwd=ROOT, check=True)


def os_key() -> str:
    system = platform.system()
    if system == "Windows":
        return "windows"
    if system == "Darwin":
        return "macos"
    if system == "Linux":
        return "linux"
    raise SystemExit(f"Unsupported OS: {system}")


def package(key: str) -> Path:
    """Shared packaging (tools/release_tools.py): same implementation
    as GitHub Actions — validate dist, archive, validate archive,
    checksum only after validation (BUILD-001/BUILD-004)."""
    sys.path.insert(0, str(ROOT / "tools"))
    import release_tools
    try:
        return release_tools.package_archive(ROOT / "dist", key, VERSION)
    except release_tools.ReleaseError as exc:
        raise SystemExit(f"Packaging failed: {exc}") from exc


# Builds the standalone desktop package (PyInstaller).
def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--no-deps", action="store_true",
                        help="skip pip install of requirements/PyInstaller")
    parser.add_argument("--skip-tests", action="store_true",
                        help="skip the unit-test run before building")
    parser.add_argument("--skip-acceptance", action="store_true",
                        help="skip post-packaging acceptance launch")
    args = parser.parse_args()

    if sys.version_info < (3, 11):
        raise SystemExit("Python 3.11+ required")
    key = os_key()
    print(f"OSINT Investigator v{VERSION} — building for {key} "
          f"({platform.machine()})")

    if not args.no_deps:
        run([sys.executable, "-m", "pip", "install", "--upgrade", "pip"])
        # Playwright package included (no Chromium download): locally an
        # installed Chrome/Edge is used for web-evidence screenshots.
        run([sys.executable, "-m", "pip", "install",
             "-r", "requirements-capture.txt", PYINSTALLER])

    if not args.skip_tests:
        import os
        env = dict(os.environ, MONITORING_SCHEDULER="false",
                   PYTHONUTF8="1", PYTHONIOENCODING="utf-8")
        print("+ unit tests (MONITORING_SCHEDULER=false)", flush=True)
        # Full suite via CI runner: same coverage, cheaper PBKDF2 cost
        # for disposable test users only (production default 600,000).
        subprocess.run([sys.executable, "tools/run_ci_tests.py"],
                       cwd=ROOT, check=True, env=env)

    for stale in (ROOT / "build",):
        shutil.rmtree(stale, ignore_errors=True)
    run([sys.executable, "-m", "PyInstaller", "--clean", "--noconfirm",
         "osint-investigator.spec"])

    archive = package(key)
    sums = ROOT / "dist" / "SHA256SUMS"
    if not args.skip_acceptance:
        sys.path.insert(0, str(ROOT / "tools"))
        import release_tools
        try:
            release_tools.acceptance(archive, key, VERSION)
        except release_tools.ReleaseError as exc:
            raise SystemExit(f"Acceptance failed: {exc}") from exc
    print(f"\nDone: {archive}")
    print(f"Checksums: {sums}")
    print("Note: binary is unsigned (SmartScreen/Gatekeeper warning on "
          "first run). Verify the SHA-256 before distributing.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
