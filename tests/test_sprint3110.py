"""v2.31.15: macOS CI timeout headroom + faster CI tests, same coverage."""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


class MacCiTimeoutTests(unittest.TestCase):
    def test_workflow_timeout_and_fail_fast(self):
        wf_path = ROOT / ".github" / "workflows" / "build-local.yml"
        if not wf_path.exists():
            self.skipTest("workflow file not in this checkout")
        wf = wf_path.read_text(encoding="utf-8")
        # macOS job was cancelled after 15m while Windows/Linux passed;
        # give every build job explicit, sufficient headroom.
        self.assertIn("timeout-minutes: 35", wf)
        # One OS failing/cancelling must not cancel the other builds.
        self.assertIn("fail-fast: false", wf)
        self.assertIn("tools/release_tools.py preflight", wf)  # BUILD-004 shared naming
        self.assertIn("tools/release_tools.py smoke", wf)  # BUILD-002 strict smoke
        # CI runs the full suite through the fast-hashing runner.
        self.assertIn("tools/run_ci_tests.py", wf)

    def test_production_pbkdf2_defaults_unchanged(self):
        # The CI speedup must never weaken production hashing/backup KDF.
        # Check the source defaults: the CI runner patches the runtime
        # values in its own process, which must not mask a lowered default.
        auth_src = (ROOT / "app" / "auth.py").read_text(encoding="utf-8")
        backup_src = (ROOT / "app" / "backup.py").read_text(encoding="utf-8")
        self.assertIn("ITERATIONS = 600_000", auth_src)
        self.assertIn("PBKDF2_ITERATIONS = 600_000", backup_src)

    def test_ci_runner_lowers_cost_only_in_process(self):
        import importlib.util

        spec = importlib.util.spec_from_file_location(
            "run_ci_tests", ROOT / "tools" / "run_ci_tests.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        self.assertLessEqual(module.TEST_PBKDF2_ITERATIONS, 10_000)
        # Importing the runner alone must not patch anything; patching is
        # explicit in apply_test_hashing_cost(), called only by main().
        runner_src = (ROOT / "tools" / "run_ci_tests.py").read_text(encoding="utf-8")
        self.assertIn("def apply_test_hashing_cost()", runner_src)


if __name__ == "__main__":
    unittest.main()
