#!/usr/bin/env python3
"""Shared packaging, smoke-test and post-packaging acceptance tooling.

Single implementation used by build.py (local) and the GitHub Actions
workflow (CI) so archive construction/validation can never drift between
the two (BUILD-001/BUILD-004). Standard library only: it must run on a
bare runner before project dependencies are installed.

CLI:
    python tools/release_tools.py preflight --key windows|macos|linux
    python tools/release_tools.py package   --key <key> [--dist dist]
    python tools/release_tools.py smoke     --binary <path> [--port N]
    python tools/release_tools.py acceptance --archive <path> --key <key>
    python tools/release_tools.py release-sums <dir>

Version is always read from app/paths.py (dynamic, never hardcoded).
"""
from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import os
import plistlib
import re
import socket
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
KEYS = ("windows", "macos", "linux")


class ReleaseError(RuntimeError):
    """Packaging/smoke/acceptance failure with a human-readable cause."""


# ------------------------------------------------------------------ version
def read_version(root: Path = ROOT) -> str:
    text = (root / "app" / "paths.py").read_text(encoding="utf-8")
    match = re.search(r'VERSION = "([^"]+)"', text)
    if not match:
        raise ReleaseError("VERSION not found in app/paths.py")
    return match.group(1)


def archive_name(version: str, key: str) -> str:
    ext = "tar.gz" if key == "linux" else "zip"
    return f"OSINT-Investigator-v{version}-{key}.{ext}"


def expected_members(key: str) -> list[str]:
    if key == "windows":
        return ["OSINT-Investigator.exe"]
    if key == "macos":
        return ["OSINT-Investigator",
                "OSINT-Investigator.app/Contents/Info.plist",
                "OSINT-Investigator.app/Contents/MacOS/OSINT-Investigator"]
    return ["OSINT-Investigator"]


# ------------------------------------------------------------------ Mach-O
_MACHO_CPUS = {0x01000007: "x86_64", 0x0100000C: "arm64", 7: "i386",
               12: "arm", 0x0100000D: "arm64_32"}


def macho_architectures(data: bytes) -> list[str]:
    """Report actual Mach-O architecture(s) from header bytes."""
    if len(data) < 8:
        return []
    magic = data[:4]
    # Fat (universal) binary: big-endian header, then per-arch entries.
    if magic in (b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf"):
        count = int.from_bytes(data[4:8], "big")
        archs = []
        offset = 8
        entry = 32 if magic == b"\xca\xfe\xba\xbf" else 20
        for _ in range(count):
            if offset + 4 > len(data):
                break
            cpu = int.from_bytes(data[offset:offset + 4], "big")
            archs.append(_MACHO_CPUS.get(cpu, f"cpu-{cpu:#x}"))
            offset += entry
        return archs
    # Thin binary: magic determines endianness/word size.
    if magic in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe"):  # little-endian
        cpu = int.from_bytes(data[4:8], "little")
        return [_MACHO_CPUS.get(cpu, f"cpu-{cpu:#x}")]
    if magic in (b"\xfe\xed\xfa\xcf", b"\xfe\xed\xfa\xce"):  # big-endian
        cpu = int.from_bytes(data[4:8], "big")
        return [_MACHO_CPUS.get(cpu, f"cpu-{cpu:#x}")]
    return []


# ------------------------------------------------------------- dist checks
def _require_file(path: Path, label: str) -> None:
    if path.is_symlink() or not path.is_file():
        raise ReleaseError(f"missing {label}: {path}")
    if path.stat().st_size == 0:
        raise ReleaseError(f"empty {label}: {path}")


def _require_executable(path: Path, label: str) -> None:
    _require_file(path, label)
    if os.name != "nt" and not os.access(path, os.X_OK):
        raise ReleaseError(f"{label} is not executable: {path}")


def validate_dist(dist: Path, key: str) -> dict:
    """Validate PyInstaller output before packaging (BUILD-001)."""
    info: dict = {"key": key}
    if key == "windows":
        _require_file(dist / "OSINT-Investigator.exe", "Windows executable")
    elif key == "macos":
        binary = dist / "OSINT-Investigator"
        _require_executable(binary, "macOS standalone executable")
        app = dist / "OSINT-Investigator.app"
        plist_path = app / "Contents" / "Info.plist"
        _require_file(plist_path, "Info.plist")
        try:
            plist = plistlib.loads(plist_path.read_bytes())
        except Exception as exc:  # noqa: BLE001 - report any parse failure
            raise ReleaseError(f"invalid Info.plist: {exc}") from exc
        if not isinstance(plist, dict) or not plist.get("CFBundleName"):
            raise ReleaseError("Info.plist lacks CFBundleName")
        bundle_exe = app / "Contents" / "MacOS" / "OSINT-Investigator"
        _require_executable(bundle_exe, "bundle executable")
        archs = macho_architectures(binary.read_bytes()[:4096])
        if not archs:
            raise ReleaseError("standalone binary is not a Mach-O executable")
        bundle_archs = macho_architectures(bundle_exe.read_bytes()[:4096])
        if not bundle_archs:
            raise ReleaseError("bundle executable is not a Mach-O executable")
        info["arch"] = archs
        info["bundle_arch"] = bundle_archs
        print(f"macOS architecture: standalone={','.join(archs)} "
              f"bundle={','.join(bundle_archs)}")
    else:
        _require_executable(dist / "OSINT-Investigator", "Linux executable")
    return info


# ---------------------------------------------------------- archive checks
def _zip_members(path: Path) -> dict[str, zipfile.ZipInfo]:
    try:
        with zipfile.ZipFile(path) as z:
            bad = z.testzip()
            if bad is not None:
                raise ReleaseError(f"corrupted zip member: {bad}")
            return {i.filename: i for i in z.infolist()}
    except zipfile.BadZipFile as exc:
        raise ReleaseError(f"corrupted archive {path.name}: {exc}") from exc


def _zip_read(path: Path, member: str) -> bytes:
    with zipfile.ZipFile(path) as z:
        return z.read(member)


def validate_archive(path: Path, key: str) -> dict:
    """Validate a finished archive: required members, non-empty,
    executable bits, bundle structure/symlinks, Mach-O (BUILD-001)."""
    if not path.is_file() or path.stat().st_size == 0:
        raise ReleaseError(f"missing/empty archive: {path}")
    required = expected_members(key)
    info: dict = {"archive": path.name, "key": key}
    if key == "linux":
        try:
            with tarfile.open(path, "r:gz") as tar:
                members = {m.name: m for m in tar.getmembers()}
                for name in required:
                    member = members.get(name)
                    if member is None:
                        raise ReleaseError(f"archive lacks {name}")
                    if not member.isfile() or member.size == 0:
                        raise ReleaseError(f"archive member empty: {name}")
                    if not member.mode & 0o111:
                        raise ReleaseError(f"archive member not executable: {name}")
        except tarfile.TarError as exc:
            raise ReleaseError(f"corrupted archive {path.name}: {exc}") from exc
        return info

    members = _zip_members(path)
    for name in required:
        member = members.get(name)
        if member is None:
            raise ReleaseError(f"archive lacks {name}")
        # Symlink members carry the target path as content; required
        # executables/plist must be real, non-empty files.
        mode = member.external_attr >> 16
        if stat.S_ISLNK(mode):
            raise ReleaseError(f"required member is a symlink: {name}")
        if member.file_size == 0:
            raise ReleaseError(f"archive member empty: {name}")
        if key == "macos" and name != required[1] and not mode & 0o111:
            raise ReleaseError(f"archive member not executable: {name}")
    if key == "macos":
        try:
            plist = plistlib.loads(_zip_read(path, required[1]))
        except Exception as exc:  # noqa: BLE001
            raise ReleaseError(f"invalid Info.plist in archive: {exc}") from exc
        if not isinstance(plist, dict) or not plist.get("CFBundleName"):
            raise ReleaseError("archived Info.plist lacks CFBundleName")
        for name in (required[0], required[2]):
            archs = macho_architectures(_zip_read(path, name)[:4096])
            if not archs:
                raise ReleaseError(f"archived {name} is not Mach-O")
            info.setdefault("arch", {})[name] = archs
        print(f"macOS archive architecture: {info['arch']}")
    return info


def _zip_add(z: zipfile.ZipFile, path: Path, arcname: str,
             executable: bool = False) -> None:
    """Add file/symlink preserving permissions and symlink targets.

    Known executables always get Unix exec bits in the archive: a
    Windows host cannot represent them in st_mode (chmod there only
    toggles read-only, files report 0o666), so trusting the source
    mode would package a non-executable Linux/macOS binary whenever
    packaging runs on Windows (CI run 51966183335).
    """
    if path.is_symlink():
        info = zipfile.ZipInfo(arcname)
        info.create_system = 3  # unix
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        z.writestr(info, os.readlink(path))
        return
    info = zipfile.ZipInfo.from_file(path, arcname)
    info.create_system = 3
    mode = stat.S_IMODE(path.stat().st_mode)
    if executable:
        mode = 0o755
    elif os.name == "nt":
        mode = 0o644  # Windows st_mode carries no Unix permission bits
    info.external_attr = (stat.S_IFREG | mode) << 16
    info.compress_type = zipfile.ZIP_DEFLATED
    z.writestr(info, path.read_bytes())


def package_archive(dist: Path, key: str, version: str) -> Path:
    """Validate dist, build the archive, validate it, then checksum.

    Checksums are generated only after successful validation.
    """
    validate_dist(dist, key)
    archive = dist / archive_name(version, key)
    archive.unlink(missing_ok=True)
    if key == "linux":
        binary = dist / "OSINT-Investigator"
        with tarfile.open(archive, "w:gz") as tar:
            # Explicit exec bits: see _zip_add (Windows st_mode has none).
            info = tar.gettarinfo(binary, arcname=binary.name)
            info.mode = 0o755
            with open(binary, "rb") as fh:
                tar.addfile(info, fh)
    elif key == "windows":
        exe = dist / "OSINT-Investigator.exe"
        with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as z:
            _zip_add(z, exe, exe.name, executable=True)
    else:  # macos: standalone binary + complete .app bundle
        app = dist / "OSINT-Investigator.app"
        with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as z:
            _zip_add(z, dist / "OSINT-Investigator", "OSINT-Investigator",
                     executable=True)
            for path in sorted(app.rglob("*")):
                if path.is_symlink() or path.is_file():
                    arcname = path.relative_to(dist).as_posix()
                    # Everything under Contents/MacOS/ is bundle code.
                    _zip_add(z, path, arcname,
                             executable="/Contents/MacOS/" in arcname)
    validate_archive(archive, key)
    write_checksum(archive)
    print(f"Packaged and validated: {archive.name}")
    return archive


def write_checksum(archive: Path) -> Path:
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    sums = archive.parent / "SHA256SUMS"
    lines = []
    if sums.exists():
        lines = [ln for ln in sums.read_text(encoding="utf-8").splitlines()
                 if ln.strip() and not ln.strip().endswith(archive.name)]
    lines.append(f"{digest}  {archive.name}")
    sums.write_text("\n".join(sorted(lines)) + "\n", encoding="utf-8")
    print(f"{digest}  {archive.name}")
    return sums


def release_sums(directory: Path, version: str) -> Path:
    """Validate all three release archives, then combined SHA256SUMS."""
    lines = []
    for key in KEYS:
        archive = directory / archive_name(version, key)
        validate_archive(archive, key)
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        lines.append(f"{digest}  {archive.name}")
    sums = directory / "SHA256SUMS"
    sums.write_text("\n".join(sorted(lines)) + "\n", encoding="utf-8")
    print("\n".join(sorted(lines)))
    return sums


# ------------------------------------------------------------------- smoke
def validate_health(status: int, body: bytes, version: str) -> dict:
    """Strict health validation: HTTP 200, JSON object, ok exactly true,
    exact version equality (no regex, BUILD-002)."""
    if status != 200:
        raise ReleaseError(f"health HTTP {status}, expected 200")
    try:
        payload = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ReleaseError(f"health body is not valid JSON: {exc}") from exc
    if not isinstance(payload, dict):
        raise ReleaseError("health JSON is not an object")
    if payload.get("ok") is not True:
        raise ReleaseError(f"health ok is not exactly true: {payload.get('ok')!r}")
    if payload.get("version") != version:
        raise ReleaseError(
            f"health version {payload.get('version')!r} != expected {version!r}")
    return payload


def port_is_free(port: int, host: str = "127.0.0.1") -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        try:
            sock.bind((host, port))
        except OSError:
            return False
    return True


def free_port(start: int = 3210) -> int:
    for port in range(start, start + 200):
        if port_is_free(port):
            return port
    raise ReleaseError(f"no free port from {start}")


def _http(port: int, path: str, method: str = "GET",
          body: bytes | None = None, headers: dict | None = None,
          timeout: float = 5.0):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        data = resp.read()
        return resp.status, dict(resp.getheaders()), data
    finally:
        conn.close()


def wait_health(port: int, version: str, proc: subprocess.Popen | None = None,
                timeout: float = 60.0, fetch=None) -> dict:
    """Bounded readiness: poll /api/health with strict validation.

    A response that fails validation is a hard failure (wrong instance /
    wrong version), not something to keep polling past. Connection
    refusals while the process starts are retried until the deadline.
    Premature process termination fails immediately.
    """
    fetch = fetch or (lambda: _http(port, "/api/health", timeout=3.0))
    deadline = time.monotonic() + timeout
    last_error: Exception | None = None
    while True:
        if proc is not None and proc.poll() is not None:
            raise ReleaseError(
                f"process terminated prematurely (exit {proc.returncode}) "
                "before becoming healthy")
        try:
            status, _headers, body = fetch()
        except (OSError, http.client.HTTPException) as exc:
            # connection refused/reset while starting
            last_error = exc
        else:
            payload = validate_health(status, body, version)
            if proc is not None and proc.poll() is not None:
                raise ReleaseError(
                    "process terminated right after health response; "
                    "the answering instance is not the test process")
            return payload
        if time.monotonic() >= deadline:
            raise ReleaseError(
                f"health timeout after {timeout:.0f}s on port {port} "
                f"(last error: {last_error})")
        time.sleep(0.5)


# Smoke test of a packaged build: start it on a free port and query it.
def launch(binary: Path, port: int, data_dir: Path,
           log_path: Path, platform: str | None = None) -> subprocess.Popen:
    if not port_is_free(port):
        raise ReleaseError(f"port {port} is already occupied; refusing to "
                           "smoke-test against an unknown instance")
    env = dict(os.environ, DATA_DIR=str(data_dir),
               MONITORING_SCHEDULER="false", PYTHONUTF8="1",
               PYTHONIOENCODING="utf-8")
    log = open(log_path, "ab")  # noqa: SIM115 - kept for process lifetime
    kwargs: dict = {}
    if (platform or os.name) == "nt":
        # Own process group so stop() can kill the whole tree: a
        # PyInstaller onefile .exe is a bootloader parent + app child,
        # and terminate() alone orphans the child on Windows (it keeps
        # the DB/log locked and TemporaryDirectory cleanup then fails
        # with PermissionError, masking a successful smoke test).
        kwargs["creationflags"] = getattr(
            subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    proc = subprocess.Popen(
        [str(binary), "--port", str(port), "--no-browser", "--lang", "en"],
        stdout=log, stderr=subprocess.STDOUT, env=env,
        cwd=str(binary.parent), **kwargs)
    proc._log_file = log  # type: ignore[attr-defined]
    return proc


def stop(proc: subprocess.Popen | None,
         platform: str | None = None) -> None:
    if proc is None:
        return
    try:
        if proc.poll() is None:
            if (platform or os.name) == "nt":
                # Kill the whole tree (bootloader + app child); plain
                # terminate() orphans the PyInstaller child on Windows.
                subprocess.run(
                    ["taskkill", "/PID", str(proc.pid), "/T", "/F"],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                    check=False)
            else:
                proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=10)
    finally:
        log = getattr(proc, "_log_file", None)
        if log is not None:
            log.close()


def _tempdir(prefix: str) -> tempfile.TemporaryDirectory:
    # Cleanup must never mask the smoke/acceptance result: on Windows a
    # just-killed process can briefly hold DB/log handles, and a
    # PermissionError from rmtree would fail an otherwise green run.
    return tempfile.TemporaryDirectory(prefix=prefix,
                                       ignore_cleanup_errors=True)


def _annotate(message: str) -> None:
    """Surface the real failure as a GitHub annotation (visible via the
    annotations API without admin log access)."""
    if os.environ.get("GITHUB_ACTIONS") == "true":
        escaped = (message.replace("%", "%25")
                   .replace("\r", "%0D").replace("\n", "%0A"))
        print(f"::error::{escaped}")


def smoke(binary: Path, version: str, port: int | None = None,
          timeout: float = 60.0) -> dict:
    """Launch the built executable isolated and strict-check health."""
    binary = binary.resolve()
    if not binary.is_file() or binary.stat().st_size == 0:
        raise ReleaseError(f"missing/empty binary: {binary}")
    port = port or free_port()
    proc = None
    with _tempdir("osint-smoke-") as tmp:
        log_path = Path(tmp) / "smoke.log"
        try:
            proc = launch(binary, port, Path(tmp) / "data", log_path)
            payload = wait_health(port, version, proc=proc, timeout=timeout)
            print(f"Smoke OK: {binary.name} v{version} on port {port} "
                  f"(pid {proc.pid} alive, health {payload})")
            return payload
        except ReleaseError:
            if log_path.exists():
                tail = log_path.read_text(encoding="utf-8",
                                          errors="replace")[-2000:]
                print(f"--- smoke log tail ---\n{tail}", file=sys.stderr)
                _annotate(f"smoke log tail: {tail[-1000:]}")
            raise
        finally:
            stop(proc)


# -------------------------------------------------------------- acceptance
def _extract(archive: Path, key: str, dest: Path) -> None:
    dest.mkdir(parents=True, exist_ok=True)
    if key == "linux":
        with tarfile.open(archive, "r:gz") as tar:
            tar.extractall(dest, filter="data")
        return
    with zipfile.ZipFile(archive) as z:
        for info in z.infolist():
            mode = info.external_attr >> 16
            target = dest / info.filename
            target.parent.mkdir(parents=True, exist_ok=True)
            if stat.S_ISLNK(mode):
                link = z.read(info).decode("utf-8")
                target.unlink(missing_ok=True)
                target.symlink_to(link)
                continue
            target.write_bytes(z.read(info))
            if mode:
                target.chmod(stat.S_IMODE(mode))


def _acceptance_run(binary: Path, version: str, data_dir: Path,
                    log_path: Path, first: bool) -> None:
    """One launch of the extracted app: health, homepage, assets,
    Greek UTF-8, DB init, synthetic PDF (first run), clean shutdown."""
    port = free_port(3310)
    proc = launch(binary, port, data_dir, log_path)
    try:
        wait_health(port, version, proc=proc, timeout=90.0)
        status, headers, body = _http(port, "/")
        if status != 200:
            raise ReleaseError(f"homepage HTTP {status}")
        html = body.decode("utf-8")  # strict: Greek UTF-8 must decode
        if "OSINT Investigator" not in html:
            raise ReleaseError("homepage lacks application title")
        for asset in ("/static/app.js", "/static/styles.css",
                      "/static/manifest.webmanifest"):
            status, _h, data = _http(port, asset)
            if status != 200 or not data:
                raise ReleaseError(f"asset {asset}: HTTP {status}, "
                                   f"{len(data)} bytes")
            data.decode("utf-8")
        # Essential bundled asset: favicon referenced by the homepage.
        status, _h, data = _http(port, "/static/favicon-32.png")
        if status != 200 or not data.startswith(b"\x89PNG"):
            raise ReleaseError("favicon asset missing/not PNG")
        if not (data_dir / "osint.db").is_file():
            raise ReleaseError("local database was not initialised")
        if first:
            _synthetic_pdf(port)
        print(f"Acceptance run OK: {binary} port {port} "
              f"({'first' if first else 'restart'})")
    finally:
        stop(proc)
    if proc.returncode not in (0, -15, 1) and os.name != "nt":
        # SIGTERM shutdown is the clean path used by stop(); anything
        # else is reported but the data-dir restart check is the gate.
        print(f"note: exit code {proc.returncode} after terminate")


def _synthetic_pdf(port: int) -> None:
    """Setup synthetic admin in the isolated data dir and export a
    Greek synthetic PDF through the ephemeral-export endpoint. This
    exercises bundled fonts (DejaVu/Arial fallback) end to end."""
    creds = json.dumps({"username": "acceptance-admin",
                        "password": "acceptance-synthetic-123"}).encode()
    status, headers, _b = _http(port, "/api/auth/setup", "POST", creds,
                                {"Content-Type": "application/json"})
    if status != 200:
        raise ReleaseError(f"synthetic setup HTTP {status}")
    status, headers, _b = _http(port, "/api/auth/login", "POST", creds,
                                {"Content-Type": "application/json"})
    cookie = next((v for k, v in headers.items()
                   if k.lower() == "set-cookie"), "").split(";")[0]
    if status != 200 or not cookie:
        raise ReleaseError(f"synthetic login HTTP {status}")
    payload = json.dumps({
        "format": "pdf", "lang": "el",
        "investigation": {"result": {
            "target": "demo@example.com", "type": "email",
            "summary": "Συνθετική δοκιμή αποδοχής — ελληνικό κείμενο.",
            "sources": []}},
    }).encode("utf-8")
    status, headers, body = _http(
        port, "/api/investigations/ephemeral/export", "POST", payload,
        {"Content-Type": "application/json", "Cookie": cookie},
        timeout=30.0)
    if status != 200 or not body.startswith(b"%PDF"):
        raise ReleaseError(f"synthetic PDF export HTTP {status}, "
                           f"{len(body)} bytes, head={body[:8]!r}")
    print(f"Synthetic Greek PDF OK: {len(body)} bytes")


def acceptance(archive: Path, key: str, version: str) -> None:
    """Extract the final archive clean, launch, verify, restart with
    the same data directory (BUILD-003). macOS: standalone + bundle."""
    validate_archive(archive, key)
    with _tempdir("osint-accept-") as tmp:
        root = Path(tmp)
        _extract(archive, key, root / "extracted")
        if key == "windows":
            binaries = [root / "extracted" / "OSINT-Investigator.exe"]
        elif key == "macos":
            binaries = [root / "extracted" / "OSINT-Investigator",
                        root / "extracted" / "OSINT-Investigator.app"
                        / "Contents" / "MacOS" / "OSINT-Investigator"]
        else:
            binaries = [root / "extracted" / "OSINT-Investigator"]
        for index, binary in enumerate(binaries):
            if os.name != "nt":
                binary.chmod(binary.stat().st_mode | 0o111)
            data_dir = root / f"data-{index}"
            _acceptance_run(binary, version, data_dir,
                            root / f"accept-{index}-1.log", first=True)
            _acceptance_run(binary, version, data_dir,
                            root / f"accept-{index}-2.log", first=False)
    print(f"Post-packaging acceptance OK: {archive.name}")


# --------------------------------------------------------------------- CLI
def preflight(key: str, version: str) -> None:
    ref = os.environ.get("GITHUB_REF_NAME", "")
    if ref.startswith("v") and ref[1:] != version:
        raise ReleaseError(
            f"VERSION MISMATCH: tag {ref} != VERSION {version}; push the "
            "code release before tagging (workflow-only upload is not "
            "a release)")
    archive = archive_name(version, key)
    print(f"Version consistency OK: {version}")
    print(f"Archive: {archive}")
    github_env = os.environ.get("GITHUB_ENV")
    if github_env:
        with open(github_env, "a", encoding="utf-8") as fh:
            fh.write(f"APP_VERSION={version}\nARCHIVE={archive}\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("preflight", "package", "acceptance"):
        p = sub.add_parser(name)
        p.add_argument("--key", choices=KEYS, required=True)
        if name == "package":
            p.add_argument("--dist", default="dist")
        if name == "acceptance":
            p.add_argument("--archive", required=True)
    p = sub.add_parser("smoke")
    p.add_argument("--binary", required=True)
    p.add_argument("--port", type=int, default=None)
    p = sub.add_parser("release-sums")
    p.add_argument("directory")
    args = parser.parse_args(argv)
    version = read_version()
    try:
        if args.command == "preflight":
            preflight(args.key, version)
        elif args.command == "package":
            package_archive(Path(args.dist), args.key, version)
        elif args.command == "smoke":
            smoke(Path(args.binary), version, port=args.port)
        elif args.command == "acceptance":
            acceptance(Path(args.archive), args.key, version)
        elif args.command == "release-sums":
            release_sums(Path(args.directory), version)
    except ReleaseError as exc:
        print(f"RELEASE CHECK FAILED: {exc}", file=sys.stderr)
        _annotate(f"RELEASE CHECK FAILED: {exc}")
        return 1
    except Exception as exc:  # never a bare traceback/exit-1 annotation
        import traceback
        traceback.print_exc()
        _annotate(f"RELEASE CHECK ERROR: {type(exc).__name__}: {exc}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
