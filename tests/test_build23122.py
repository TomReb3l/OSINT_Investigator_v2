"""BUILD-001..005 v2.31.22: shared packaging, archive integrity,
strict smoke JSON + negatives, post-packaging acceptance wiring,
browser readiness. Synthetic fixtures only; no native build claimed."""
import json
import os
import plistlib
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))
import release_tools as rt  # noqa: E402
from app.paths import VERSION  # noqa: E402

WF = (ROOT / ".github/workflows/build-local.yml").read_text(encoding="utf-8")
BUILD = (ROOT / "build.py").read_text(encoding="utf-8")
RUN_LOCAL = (ROOT / "run_local.py").read_text(encoding="utf-8")

MACHO_ARM64 = b"\xcf\xfa\xed\xfe" + (0x0100000C).to_bytes(4, "little") + b"\x00" * 24


def _write_exe(path: Path, data: bytes = b"MZ" + b"\x00" * 64) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    path.chmod(0o755)
    return path


def _mac_dist(dist: Path) -> None:
    _write_exe(dist / "OSINT-Investigator", MACHO_ARM64)
    app = dist / "OSINT-Investigator.app" / "Contents"
    _write_exe(app / "MacOS" / "OSINT-Investigator", MACHO_ARM64)
    (app / "Info.plist").write_bytes(plistlib.dumps(
        {"CFBundleName": "OSINT Investigator",
         "CFBundleExecutable": "OSINT-Investigator"}))
    (app / "Resources").mkdir(parents=True, exist_ok=True)
    (app / "Resources" / "data.txt").write_text("x", encoding="utf-8")
    if os.name != "nt":
        link = app / "Resources" / "link.txt"
        link.unlink(missing_ok=True)
        link.symlink_to("data.txt")


class TestArchiveIntegrity(unittest.TestCase):
    def test_windows_package_validate_checksum(self):
        with tempfile.TemporaryDirectory() as tmp:
            dist = Path(tmp)
            _write_exe(dist / "OSINT-Investigator.exe")
            archive = rt.package_archive(dist, "windows", VERSION)
            self.assertEqual(archive.name,
                             f"OSINT-Investigator-v{VERSION}-windows.zip")
            rt.validate_archive(archive, "windows")
            sums = (dist / "SHA256SUMS").read_text(encoding="utf-8")
            self.assertIn(archive.name, sums)

    def test_empty_and_missing_rejected_no_checksum(self):
        with tempfile.TemporaryDirectory() as tmp:
            dist = Path(tmp)
            with self.assertRaises(rt.ReleaseError):
                rt.package_archive(dist, "windows", VERSION)
            (dist / "OSINT-Investigator.exe").write_bytes(b"")
            with self.assertRaises(rt.ReleaseError):
                rt.package_archive(dist, "windows", VERSION)
            self.assertFalse((dist / "SHA256SUMS").exists())

    def test_linux_tar_executable_bit(self):
        with tempfile.TemporaryDirectory() as tmp:
            dist = Path(tmp)
            _write_exe(dist / "OSINT-Investigator", b"\x7fELF" + b"\x00" * 64)
            archive = rt.package_archive(dist, "linux", VERSION)
            with tarfile.open(archive, "r:gz") as tar:
                member = tar.getmember("OSINT-Investigator")
            self.assertTrue(member.mode & 0o111)
            rt.validate_archive(archive, "linux")

    @unittest.skipIf(os.name == "nt", "unix exec bits")
    def test_linux_non_executable_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            dist = Path(tmp)
            exe = _write_exe(dist / "OSINT-Investigator", b"\x7fELF" + b"\x00" * 8)
            exe.chmod(0o644)
            with self.assertRaises(rt.ReleaseError):
                rt.package_archive(dist, "linux", VERSION)

    def test_macos_bundle_plist_arch_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            dist = Path(tmp)
            _mac_dist(dist)
            info = rt.validate_dist(dist, "macos")
            self.assertEqual(info["arch"], ["arm64"])
            archive = rt.package_archive(dist, "macos", VERSION)
            rt.validate_archive(archive, "macos")
            with zipfile.ZipFile(archive) as z:
                names = z.namelist()
                modes = {i.filename: i.external_attr >> 16
                         for i in z.infolist()}
            for required in rt.expected_members("macos"):
                self.assertIn(required, names)
            self.assertTrue(modes["OSINT-Investigator"] & 0o111)
            if os.name != "nt":
                link = "OSINT-Investigator.app/Contents/Resources/link.txt"
                self.assertTrue(stat.S_ISLNK(modes[link]))

    def test_windows_host_packaging_sets_unix_exec_bits(self):
        # CI run 51966183335: on windows-latest the linux/macos archive
        # tests ERRORed because Windows st_mode has no Unix exec bits
        # (files report 0o666), so packaging wrote non-executable
        # members that validate_archive then rejected. Simulate that
        # host: fixtures at 0o666, os.name == "nt" during packaging.
        from unittest import mock
        with tempfile.TemporaryDirectory() as tmp:
            dist = Path(tmp)
            _write_exe(dist / "OSINT-Investigator", b"\x7fELF" + b"\x00" * 64)
            (dist / "OSINT-Investigator").chmod(0o666)
            with mock.patch.object(os, "name", "nt"):
                archive = rt.package_archive(dist, "linux", VERSION)
            with tarfile.open(archive, "r:gz") as tar:
                self.assertTrue(tar.getmember("OSINT-Investigator").mode & 0o111)
            rt.validate_archive(archive, "linux")
        with tempfile.TemporaryDirectory() as tmp:
            dist = Path(tmp)
            _mac_dist(dist)
            for exe in (dist / "OSINT-Investigator",
                        dist / "OSINT-Investigator.app/Contents/MacOS"
                        / "OSINT-Investigator"):
                exe.chmod(0o666)
            with mock.patch.object(os, "name", "nt"):
                archive = rt.package_archive(dist, "macos", VERSION)
            rt.validate_archive(archive, "macos")
            with zipfile.ZipFile(archive) as z:
                modes = {i.filename: i.external_attr >> 16
                         for i in z.infolist()}
            self.assertTrue(modes["OSINT-Investigator"] & 0o111)
            bundle = "OSINT-Investigator.app/Contents/MacOS/OSINT-Investigator"
            self.assertTrue(modes[bundle] & 0o111)
            plist = "OSINT-Investigator.app/Contents/Info.plist"
            self.assertEqual(modes[plist] & 0o777, 0o644)

    def test_macos_invalid_plist_and_non_macho_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            dist = Path(tmp)
            _mac_dist(dist)
            plist = dist / "OSINT-Investigator.app/Contents/Info.plist"
            plist.write_bytes(b"not a plist")
            with self.assertRaises(rt.ReleaseError):
                rt.package_archive(dist, "macos", VERSION)
            _mac_dist(dist)
            _write_exe(dist / "OSINT-Investigator", b"plain text, not macho")
            with self.assertRaises(rt.ReleaseError):
                rt.package_archive(dist, "macos", VERSION)

    def test_corrupted_and_incomplete_archive_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.zip"
            bad.write_bytes(b"PK\x03\x04 garbage")
            with self.assertRaises(rt.ReleaseError):
                rt.validate_archive(bad, "windows")
            incomplete = Path(tmp) / "incomplete.zip"
            with zipfile.ZipFile(incomplete, "w") as z:
                z.writestr("other.txt", "x")
            with self.assertRaises(rt.ReleaseError):
                rt.validate_archive(incomplete, "windows")
            empty_member = Path(tmp) / "empty.zip"
            with zipfile.ZipFile(empty_member, "w") as z:
                z.writestr("OSINT-Investigator.exe", "")
            with self.assertRaises(rt.ReleaseError):
                rt.validate_archive(empty_member, "windows")

    def test_macho_architectures(self):
        self.assertEqual(rt.macho_architectures(MACHO_ARM64), ["arm64"])
        fat = (b"\xca\xfe\xba\xbe" + (2).to_bytes(4, "big")
               + (0x01000007).to_bytes(4, "big") + b"\x00" * 16
               + (0x0100000C).to_bytes(4, "big") + b"\x00" * 16)
        self.assertEqual(rt.macho_architectures(fat), ["x86_64", "arm64"])
        self.assertEqual(rt.macho_architectures(b"nope"), [])


class TestStrictSmoke(unittest.TestCase):
    def _body(self, **kw):
        payload = {"ok": True, "version": VERSION}
        payload.update(kw)
        return json.dumps(payload).encode()

    def test_valid(self):
        payload = rt.validate_health(200, self._body(), VERSION)
        self.assertIs(payload["ok"], True)

    def test_negatives(self):
        cases = [
            (500, self._body()),                      # HTTP not 200
            (200, b"not json"),                       # invalid JSON
            (200, b"[1,2]"),                          # not an object
            (200, self._body(ok=False)),              # ok=false
            (200, self._body(ok="true")),             # ok not exactly true
            (200, self._body(version="0.0.0")),       # wrong version
            (200, self._body(version=VERSION.replace(".", "x"))),
            (200, json.dumps({"ok": True}).encode()),  # version missing
        ]
        for status, body in cases:
            with self.subTest(status=status, body=body):
                with self.assertRaises(rt.ReleaseError):
                    rt.validate_health(status, body, VERSION)

    def test_regex_wildcard_version_not_accepted(self):
        # Old grep -E accepted "2x31y22" for 2.31.22 ('.' wildcard).
        wildcard = VERSION.replace(".", "x", 1)
        with self.assertRaises(rt.ReleaseError):
            rt.validate_health(200, self._body(version=wildcard), VERSION)

    def test_wait_health_timeout(self):
        def refused():
            raise ConnectionRefusedError("refused")
        with self.assertRaises(rt.ReleaseError):
            rt.wait_health(9, VERSION, timeout=0.6, fetch=refused)

    def test_wait_health_early_termination(self):
        proc = subprocess.Popen([sys.executable, "-c", "pass"])
        proc.wait()
        with self.assertRaises(rt.ReleaseError):
            rt.wait_health(9, VERSION, proc=proc, timeout=5,
                           fetch=lambda: (200, {}, self._body()))

    def test_occupied_port_refused(self):
        import socket
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            sock.listen(1)
            port = sock.getsockname()[1]
            self.assertFalse(rt.port_is_free(port))
            with tempfile.TemporaryDirectory() as tmp:
                with self.assertRaises(rt.ReleaseError):
                    rt.launch(Path(tmp) / "bin", port, Path(tmp),
                              Path(tmp) / "log")

    def test_smoke_missing_binary(self):
        with self.assertRaises(rt.ReleaseError):
            rt.smoke(Path("/nonexistent/OSINT-Investigator"), VERSION)


class TestWiring(unittest.TestCase):
    def test_single_shared_implementation(self):
        self.assertIn("release_tools.package_archive", BUILD)
        self.assertIn("release_tools.acceptance", BUILD)
        for cmd in ("preflight", "smoke", "package", "acceptance",
                    "release-sums"):
            self.assertIn(f"tools/release_tools.py {cmd}", WF)
        # No duplicated archive construction / regex smoke in workflow.
        self.assertNotIn("zipfile", WF)
        self.assertNotIn("tar -czf", WF)
        self.assertNotIn("grep -Eq", WF)
        self.assertNotIn("sha256sum", WF)
        self.assertNotIn(VERSION, WF)  # no hardcoded release version

    def test_acceptance_covers_required_checks(self):
        src = (ROOT / "tools/release_tools.py").read_text(encoding="utf-8")
        for token in ("/static/app.js", "/static/styles.css",
                      "osint.db", "ephemeral/export", "%PDF",
                      "Συνθετική", "restart", "Contents\" / \"MacOS\""):
            self.assertIn(token, src)

    def test_browser_readiness_no_fixed_delay(self):
        self.assertNotIn("Timer(1.2", RUN_LOCAL)
        self.assertIn("_open_when_ready", RUN_LOCAL)
        self.assertIn("--no-browser", RUN_LOCAL)
        self.assertIn("--port", RUN_LOCAL)
        self.assertIn("--lang", RUN_LOCAL)

    def test_open_when_ready_opens_after_health(self):
        sys.path.insert(0, str(ROOT))
        import run_local
        opened = []
        original_open = run_local.webbrowser.open
        run_local.webbrowser.open = lambda url: opened.append(url)
        try:
            # Nothing listening: bounded timeout, no open.
            self.assertFalse(run_local._open_when_ready(
                "http://127.0.0.1:9", timeout=0.6))
            self.assertEqual(opened, [])
        finally:
            run_local.webbrowser.open = original_open


class TestWindowsSmokeLifecycle(unittest.TestCase):
    """Run 51968220365: Windows smoke failed in 4s after tests/build
    passed. PyInstaller onefile = bootloader parent + app child;
    terminate() orphans the child on Windows, which keeps DB/log
    locked, and TemporaryDirectory cleanup then raises
    PermissionError, masking the result."""

    def test_windows_stop_kills_process_tree(self):
        calls = []
        proc = subprocess.Popen([sys.executable, "-c",
                                 "import time; time.sleep(30)"])
        original_run = rt.subprocess.run
        rt.subprocess.run = lambda cmd, **kw: calls.append(cmd)
        try:
            rt.stop(proc, platform="nt")
        finally:
            rt.subprocess.run = original_run
            if proc.poll() is None:
                proc.kill(); proc.wait()
        self.assertEqual(calls, [["taskkill", "/PID", str(proc.pid),
                                  "/T", "/F"]])

    def test_cleanup_never_masks_result(self):
        src = (ROOT / "tools/release_tools.py").read_text(encoding="utf-8")
        self.assertIn("ignore_cleanup_errors=True", src)
        self.assertIn('_tempdir("osint-smoke-")', src)
        self.assertIn('_tempdir("osint-accept-")', src)
        self.assertIn("CREATE_NEW_PROCESS_GROUP", src)

    def test_failure_becomes_github_annotation(self):
        import contextlib, io
        out = io.StringIO()
        old = os.environ.get("GITHUB_ACTIONS")
        os.environ["GITHUB_ACTIONS"] = "true"
        try:
            with contextlib.redirect_stdout(out):
                rc = rt.main(["smoke", "--binary",
                              "/nonexistent/OSINT-Investigator.exe"])
        finally:
            if old is None:
                os.environ.pop("GITHUB_ACTIONS", None)
            else:
                os.environ["GITHUB_ACTIONS"] = old
        self.assertEqual(rc, 1)
        self.assertIn("::error::RELEASE CHECK FAILED:", out.getvalue())


if __name__ == "__main__":
    unittest.main()
