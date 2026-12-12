import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


TOOL = Path(__file__).resolve().parents[1] / "inspect_rollback_log.py"


class RollbackEvidenceTests(unittest.TestCase):
    def run_tool(self, data, expected=None):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "fixture.log"
            path.write_bytes(data)
            args = [sys.executable, str(TOOL), str(path)]
            if expected is not None:
                args += ["--sha256", expected]
            return subprocess.run(args, capture_output=True, text=True, check=False)

    def test_marker_and_action_positions_do_not_claim_success(self):
        data = ("ActionStart(RestoreKermariaServerServices)\n"
                "CustomActionRollback(Action=Something)\n"
                "Error in rollback skipped.\n"
                "Product: fixture -- Installation failed.\n").encode()
        result = self.run_tool(data, hashlib.sha256(data).hexdigest())
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["skipped_rollback_lines"], [3])
        self.assertEqual(report["rollback_step_lines"], [1, 2])
        self.assertEqual(report["interpretation"], "incomplete_evidence")
        self.assertNotIn("Something", result.stdout)

    def test_no_marker_does_not_prove_rollback(self):
        report = json.loads(self.run_tool("1602\n".encode("utf-16")).stdout)
        self.assertEqual(report["skipped_rollback_lines"], [])
        self.assertEqual(report["interpretation"], "incomplete_evidence")

    def test_hash_mismatch_fails_closed(self):
        result = self.run_tool(b"Error in rollback skipped.\n", "0" * 64)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")

    def test_invalid_expected_hash_is_rejected(self):
        for expected in ("broken", ""):
            with self.subTest(expected=expected):
                result = self.run_tool(b"fixture", expected)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, "")


if __name__ == "__main__":
    unittest.main()
