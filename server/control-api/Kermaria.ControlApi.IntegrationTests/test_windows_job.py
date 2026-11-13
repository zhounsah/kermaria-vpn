"""Tests LAB_ONLY du confinement Windows, sans signaler de PID numérique."""
import os
from pathlib import Path
import sys
import unittest
import windows_job

class WindowsJobTests(unittest.TestCase):
    def test_normal_exit(self):
        result = windows_job.run([sys.executable, "-c", "import sys; assert sys.stdin.read(1) == 'G'; print('ok')"], Path.cwd(), os.environ.copy(), timeout=5)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout.strip(), "ok")

    def test_timeout_terminates_job_and_descendant(self):
        code = "import sys,subprocess,time; assert sys.stdin.read(1)=='G'; subprocess.Popen([sys.executable,'-c','import time; time.sleep(60)']); time.sleep(60)"
        with self.assertRaisesRegex(RuntimeError, "job isolé arrêté"):
            windows_job.run([sys.executable, "-c", code], Path.cwd(), os.environ.copy(), timeout=1)

if __name__ == "__main__":
    unittest.main()
