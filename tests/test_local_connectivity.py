"""Unit tests: local-first paths/port/browser discovery + connectivity."""
import os
import socket
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import httpx

from app import capture, connectivity
from app.paths import (find_free_port, local_data_dir, proxy_from_env,
                       resource_base)


class LocalDataDirTests(unittest.TestCase):
    def test_explicit_data_dir_wins(self):
        self.assertEqual(
            local_data_dir(platform="win32", env={"DATA_DIR": "/tmp/x"}),
            Path("/tmp/x"))

    def test_windows_localappdata(self):
        result = local_data_dir(
            platform="win32",
            env={"LOCALAPPDATA": r"C:\Users\inv\AppData\Local"},
            home=Path(r"C:\Users\inv"))
        self.assertEqual(
            result,
            Path(r"C:\Users\inv\AppData\Local") / "OSINT Investigator")

    def test_macos_application_support(self):
        result = local_data_dir(platform="darwin", env={},
                                home=Path("/Users/inv"))
        self.assertEqual(
            result,
            Path("/Users/inv/Library/Application Support/OSINT Investigator"))

    def test_linux_xdg_and_default(self):
        self.assertEqual(
            local_data_dir(platform="linux", env={"XDG_DATA_HOME": "/tmp/xdg"},
                           home=Path("/home/inv")),
            Path("/tmp/xdg/osint-investigator"))
        self.assertEqual(
            local_data_dir(platform="linux", env={}, home=Path("/home/inv")),
            Path("/home/inv/.local/share/osint-investigator"))

    def test_resource_base_has_static(self):
        self.assertTrue((resource_base() / "static" / "index.html").exists())


class ConsoleEncodingTests(unittest.TestCase):
    def test_greek_banner_survives_cp1252_console(self):
        # Regression: the Windows .exe died at startup with
        # UnicodeEncodeError (cp1252) printing the Greek banner.
        root = Path(__file__).resolve().parent.parent
        env = {**os.environ, "PYTHONIOENCODING": "cp1252"}
        result = subprocess.run(
            [sys.executable, "-c",
             "import run_local; print('τοπική λειτουργία — Διεύθυνση')"],
            cwd=root, env=env, capture_output=True, text=True,
            encoding="utf-8", errors="replace", timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("τοπική λειτουργία", result.stdout)


class FreePortTests(unittest.TestCase):
    def test_skips_occupied_port(self):
        with socket.socket() as blocker:
            blocker.bind(("127.0.0.1", 0))
            occupied = blocker.getsockname()[1]
            blocker.listen(1)
            found = find_free_port(occupied)
            self.assertNotEqual(found, occupied)
            self.assertGreater(found, occupied)


class SystemBrowserTests(unittest.TestCase):
    def test_explicit_env_wins(self):
        self.assertEqual(
            capture.find_system_browser(
                env={"CHROMIUM_EXECUTABLE_PATH": "/opt/chrome"}),
            "/opt/chrome")

    def test_windows_chrome_discovery(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            chrome = (Path(tmp) / "Google" / "Chrome" / "Application"
                      / "chrome.exe")
            chrome.parent.mkdir(parents=True)
            chrome.touch()
            self.assertEqual(
                capture.find_system_browser(
                    platform="win32", env={"LOCALAPPDATA": tmp,
                                           "PROGRAMFILES": tmp + "-none",
                                           "PROGRAMFILES(X86)": tmp + "-none"}),
                str(chrome))


class ProxyEnvTests(unittest.TestCase):
    def test_standard_proxy_honoured_no_proxy_ignored(self):
        env = {"HTTPS_PROXY": "http://proxy.example.gr:3128",
               "NO_PROXY": "localhost,[::1]"}
        self.assertEqual(proxy_from_env(env), "http://proxy.example.gr:3128")

    def test_explicit_osint_proxy_wins_and_garbage_skipped(self):
        self.assertEqual(
            proxy_from_env({"OSINT_PROXY_URL": "proxy.example.gr:8080",
                            "HTTPS_PROXY": "http://other:1"}),
            "http://proxy.example.gr:8080")
        self.assertIsNone(proxy_from_env({"HTTPS_PROXY": "http://[::1"}))
        self.assertIsNone(proxy_from_env({}))


class ConnectivityTests(unittest.IsolatedAsyncioTestCase):
    async def test_online_when_endpoint_answers(self):
        transport = httpx.MockTransport(
            lambda request: httpx.Response(200, json={}))
        result = await connectivity.check_connectivity(transport=transport)
        self.assertTrue(result["online"])
        self.assertEqual(len(result["endpoints"]), 2)

    async def test_offline_message_keeps_local_data_available(self):
        def handler(request):
            raise httpx.ConnectError("no route", request=request)

        result = await connectivity.check_connectivity(
            transport=httpx.MockTransport(handler))
        self.assertFalse(result["online"])
        self.assertIn("παραμένουν διαθέσιμα τοπικά", result["message"])
        self.assertTrue(all(not e["ok"] for e in result["endpoints"]))


if __name__ == "__main__":
    unittest.main()
