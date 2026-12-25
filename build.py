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
import hashlib
import platform
import shutil
import subprocess
import sys
import tarfile
import zipfile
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
    dist = ROOT / "dist"
    base = f"OSINT-Investigator-v{VERSION}-{key}"
    if key == "windows":
        exe = dist / "OSINT-Investigator.exe"
        if not exe.exists():
            raise SystemExit(f"Missing {exe}")
        archive = dist / f"{base}.zip"
        with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as z:
            z.write(exe, exe.name)
        return archive
    if key == "macos":
        app = dist / "OSINT-Investigator.app"
        binary = dist / "OSINT-Investigator"
        archive = dist / f"{base}.zip"
        with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as z:
            if app.exists():
                for path in sorted(app.rglob("*")):
                    if path.is_file() or path.is_symlink():
                        z.write(path, path.relative_to(dist))
            if binary.exists():
                z.write(binary, binary.name)
            if not app.exists() and not binary.exists():
                raise SystemExit("Missing macOS .app/binary in dist/")
        return archive
    binary = dist / "OSINT-Investigator"
    if not binary.exists():
        raise SystemExit(f"Missing {binary}")
    archive = dist / f"{base}.tar.gz"
    with tarfile.open(archive, "w:gz") as t:
        t.add(binary, arcname=binary.name)
    return archive


def write_sums(archive: Path) -> Path:
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    sums = archive.parent / "SHA256SUMS"
    lines = []
    if sums.exists():
        lines = [ln for ln in sums.read_text(encoding="utf-8").splitlines()
                 if ln.strip() and not ln.strip().endswith(archive.name)]
    lines.append(f"{digest}  {archive.name}")
    sums.write_text("\n".join(sorted(lines)) + "\n", encoding="utf-8")
    return sums


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--no-deps", action="store_true",
                        help="skip pip install of requirements/PyInstaller")
    parser.add_argument("--skip-tests", action="store_true",
                        help="skip the unit-test run before building")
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
    sums = write_sums(archive)
    print(f"\nDone: {archive}")
    print(f"Checksums: {sums}")
    print("Note: binary is unsigned (SmartScreen/Gatekeeper warning on "
          "first run). Verify the SHA-256 before distributing.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
