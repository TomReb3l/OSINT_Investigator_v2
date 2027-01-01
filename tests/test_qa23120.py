"""v2.31.20: CI workflow run 51931609837 remediation.

Windows failed in the version preflight before setup-python: the inline
script read app/paths.py / the workflow with the platform default
encoding (cp1252 on Windows) and died on Greek/em-dash UTF-8 bytes.
Ubuntu failed in Run tests with only "exit code 1" visible in
annotations; the test step now names FAIL/ERROR tests via ::error::
annotations and uploads the full log on failure.
"""
import pathlib
import unittest

from app.paths import VERSION

ROOT = pathlib.Path(__file__).resolve().parent.parent
WF = (ROOT / ".github/workflows/build-local.yml").read_text(encoding="utf-8")


class Qa23120WorkflowTests(unittest.TestCase):
    def test_version(self):
        self.assertEqual(VERSION, "1.9.14")
        # Archive names are derived from VERSION at runtime: no hardcoded
        # version in the workflow, so tagging main can never race a
        # manual workflow upload (root cause of the v2.31.20 run failure).
        self.assertNotIn("OSINT-Investigator-v1.9.14-", WF)
        # v2.31.23 BUILD-004: dynamic naming lives in the shared
        # tools/release_tools.py used by build.py and Actions alike.
        rt = (ROOT / "tools/release_tools.py").read_text(encoding="utf-8")
        self.assertIn('f"OSINT-Investigator-v{version}-{key}.{ext}"', rt)
        self.assertIn("tools/release_tools.py preflight", WF)

    def test_setup_python_before_preflight_and_utf8(self):
        # Check the step ordering independently of a mutable version tag.
        # Supply-chain hardening pins this action to a verified commit SHA.
        setup_python = "actions/setup-python@a26af69be951a213d495a4c3e4e4022e16d87065"
        self.assertIn(setup_python, WF)
        self.assertLess(WF.index(setup_python),
                        WF.index("Check version consistency"))
        # v2.31.23: preflight moved to tools/release_tools.py, which
        # reads app/paths.py with explicit UTF-8; workflow sets UTF-8 env.
        rt = (ROOT / "tools/release_tools.py").read_text(encoding="utf-8")
        self.assertIn('read_text(encoding="utf-8")', rt)
        self.assertIn('PYTHONUTF8: "1"', WF)
        self.assertNotIn(".read_text()", WF)

    def test_preflight_inputs_are_utf8_greek(self):
        # The exact bytes that killed cp1252: Greek + em dash must decode
        # as UTF-8 (and would fail under cp1252/ascii defaults).
        paths = (ROOT / "app/paths.py").read_bytes()
        paths.decode("utf-8")
        with self.assertRaises(UnicodeDecodeError):
            paths.decode("ascii")

    def test_test_failure_is_diagnosable(self):
        self.assertIn("tee ci-tests.log", WF)
        self.assertIn("PIPESTATUS[0]", WF)
        self.assertIn("::error::$line", WF)
        self.assertIn("ci-test-log-${{ matrix.key }}", WF)
        self.assertIn("if: failure()", WF)

    def test_package_step_reads_archive_from_env(self):
        # Run 51946082690 (tag v2.31.21): tests/smoke passed, Package
        # archive failed on Ubuntu+Windows. The dynamic-archive change
        # left "$ARCHIVE" inside quoted heredocs (<<'EOF'), where the
        # shell does NOT expand variables: Python opened a literal file
        # named $ARCHIVE and died with FileNotFoundError. Python snippets
        # must read os.environ["ARCHIVE"] instead.
        self.assertNotIn('archive = "$ARCHIVE"', WF)
        self.assertNotIn('Path("$ARCHIVE")', WF)
        self.assertNotIn("ZipFile('$ARCHIVE'", WF)
        # v2.31.23 BUILD-004: packaging moved to tools/release_tools.py;
        # no inline Python heredocs remain in the workflow at all.
        self.assertNotIn("<<'EOF'", WF)
        self.assertIn("tools/release_tools.py package", WF)


if __name__ == "__main__":
    unittest.main()
