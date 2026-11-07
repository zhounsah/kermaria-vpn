import asyncio
import io
import json
import logging
import os
from pathlib import Path
import runpy
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "candidate"))
SECRET = "CANARY-command-token-password-stderr"


class DiagnosticTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        p = Path(cls.tmp.name)
        for name in ("key", "hosts", "password", "KERMARIA-SRV-01.home.bzh.pem"):
            (p / name).write_text("fixture", encoding="utf-8")
        (p / "targets.json").write_text('{"KERMARIA-SRV-01.home.bzh":"windows"}', encoding="utf-8")
        values = {"ADMIN_OAUTH_ISSUER": "https://invalid.test", "ADMIN_OAUTH_JWKS_URL": "https://invalid.test/jwks",
                  "ADMIN_OAUTH_AUDIENCE": "fixture", "ADMIN_ALLOWED_SUBJECTS": "fixture",
                  "ADMIN_WINDOWS_USER": "fixture", "ADMIN_WINDOWS_PASSWORD_FILE": str(p / "password"),
                  "ADMIN_SSH_KEY_FILE": str(p / "key"), "ADMIN_KNOWN_HOSTS_FILE": str(p / "hosts"),
                  "ADMIN_CERT_DIR": str(p), "ADMIN_TARGETS_FILE": str(p / "targets.json")}
        cls.env = patch.dict(os.environ, values)
        cls.env.start()
        import admin_executor.server as server
        cls.server = server

    @classmethod
    def tearDownClass(cls):
        cls.env.stop()
        cls.tmp.cleanup()

    def test_worker_diagnostic_rejects_untrusted_stderr(self):
        parse = self.server.worker_diagnostic
        self.assertEqual(parse(b'{"stage":"remote_execute","error_class":"OSError","code":"worker_exception"}'),
                         ("remote_execute", "OSError", "worker_exception"))
        for value in (SECRET.encode(), b'{"stage":[],"error_class":"Other","code":"worker_exception"}',
                      b'{"stage":"remote_execute","error_class":"Other","code":"worker_exception","secret":"x"}',
                      b'x' * 513):
            self.assertEqual(parse(value), ("worker", "Other", "worker_failed"))

    def test_parent_maps_worker_failure_without_copying_stderr(self):
        class Process:
            returncode = 1
            async def communicate(self, payload):
                self.payload = payload
                return b"", b'{"stage":"credential","error_class":"OSError","code":"worker_exception"}'
        process = Process()
        async def create(*args, **kwargs): return process
        with patch.object(self.server.asyncio, "create_subprocess_exec", create):
            with self.assertRaises(self.server.ExecutorDiagnostic) as caught:
                asyncio.run(self.server.run_windows("fixture", SECRET))
        self.assertEqual((caught.exception.stage, caught.exception.error_class, caught.exception.code),
                         ("credential", "OSError", "worker_exception"))
        self.assertNotIn(SECRET, str(caught.exception))

    def test_timeout_keeps_existing_response(self):
        class Process:
            async def communicate(self, payload): raise TimeoutError(SECRET)
            def kill(self): self.killed = True
            async def wait(self): return None
        process = Process()
        async def create(*args, **kwargs): return process
        with patch.object(self.server.asyncio, "create_subprocess_exec", create):
            result = asyncio.run(self.server.run_windows("fixture", SECRET))
        self.assertTrue(process.killed)
        self.assertTrue(result["timed_out"])
        self.assertEqual(result["stderr"], "")

    def test_endpoint_failure_correlates_without_secret(self):
        from starlette.testclient import TestClient
        async def verify(_):
            return "fixture"
        async def fail(*_):
            raise self.server.ExecutorDiagnostic("remote_execute", "OSError", "worker_exception")
        with patch.object(self.server, "verify", verify), patch.object(self.server, "run_windows", fail), \
             self.assertLogs("home_bzh_admin.audit", logging.INFO) as logs:
            response = TestClient(self.server.app).post("/execute", headers={"Authorization": "Bearer " + SECRET},
                    json={"target": "KERMARIA-SRV-01.home.bzh", "shell": "powershell", "command": SECRET})
        event = json.loads(logs.records[0].getMessage())
        self.assertEqual(response.status_code, 502)
        self.assertEqual(response.json()["error"], "execution_failed")
        self.assertEqual(response.json()["correlation_id"], event["correlation_id"])
        self.assertEqual(event["diagnostic"], {"stage": "remote_execute", "error_class": "OSError", "code": "worker_exception"})
        self.assertNotIn(SECRET, str(response.json()) + str(event))
        import hashlib
        self.assertEqual(event["command_sha256_prefix"], hashlib.sha256(SECRET.encode()).hexdigest()[:20])

    def test_worker_exception_outputs_only_fixed_fields(self):
        class Client:
            def __init__(self, *args, **kwargs): pass
            def __enter__(self): return self
            def __exit__(self, *args): pass
            def execute_ps(self, command): raise OSError(SECRET)
        fake = types.ModuleType("pypsrp.client")
        fake.Client = Client
        stdin = types.SimpleNamespace(buffer=io.BytesIO(json.dumps({"host": "fixture", "command": SECRET}).encode()))
        stderr = io.StringIO()
        with patch.dict(sys.modules, {"pypsrp": types.ModuleType("pypsrp"), "pypsrp.client": fake}), \
             patch.object(sys, "stdin", stdin), patch.object(sys, "stderr", stderr):
            with self.assertRaises(SystemExit) as exit_code:
                runpy.run_path(str(ROOT / "candidate/admin_executor/winrm_worker.py"), run_name="__main__")
        self.assertEqual(exit_code.exception.code, 1)
        self.assertEqual(json.loads(stderr.getvalue()), {"stage": "remote_execute", "error_class": "OSError", "code": "worker_exception"})
        self.assertNotIn(SECRET, stderr.getvalue())

    def test_real_requests_exception_types_are_bounded(self):
        # The locally available pip-vendored requests is used offline; production
        # resolves its own requests installation, whose version is not pinned here.
        from pip._vendor import requests
        cases = [(requests.exceptions.ConnectTimeout, "RequestsConnectTimeout"),
                 (requests.exceptions.ReadTimeout, "RequestsReadTimeout"),
                 (requests.exceptions.Timeout, "RequestsTimeout"),
                 (requests.exceptions.SSLError, "RequestsSSLError"),
                 (requests.exceptions.ProxyError, "RequestsProxyError"),
                 (requests.exceptions.ConnectionError, "RequestsConnectionError"),
                 (requests.exceptions.HTTPError, "RequestsHTTPError")]
        for exception_type, label in cases:
            with self.subTest(label=label):
                class Client:
                    def __init__(self, *args, **kwargs): pass
                    def __enter__(self): return self
                    def __exit__(self, *args): pass
                    def execute_ps(self, command): raise exception_type(SECRET)
                fake = types.ModuleType("pypsrp.client")
                fake.Client = Client
                stdin = types.SimpleNamespace(buffer=io.BytesIO(json.dumps({"host": "fixture", "command": SECRET}).encode()))
                stderr = io.StringIO()
                with patch.dict(sys.modules, {"pypsrp": types.ModuleType("pypsrp"), "pypsrp.client": fake,
                                             "requests": requests}), \
                     patch.object(sys, "stdin", stdin), patch.object(sys, "stderr", stderr):
                    with self.assertRaises(SystemExit):
                        runpy.run_path(str(ROOT / "candidate/admin_executor/winrm_worker.py"), run_name="__main__")
                payload = stderr.getvalue()
                self.assertEqual(json.loads(payload)["error_class"], label)
                self.assertEqual(self.server.worker_diagnostic(payload.encode()),
                                 ("remote_execute", label, "worker_exception"))
                self.assertNotIn(SECRET, payload)

    def test_unexpected_runner_exception_is_sanitized(self):
        from starlette.testclient import TestClient
        async def verify(_): return "fixture"
        async def fail(*_): raise ValueError(SECRET)
        with patch.object(self.server, "verify", verify), patch.object(self.server, "run_windows", fail), \
             self.assertLogs("home_bzh_admin.audit", logging.INFO) as logs:
            response = TestClient(self.server.app).post("/execute", headers={"Authorization": "Bearer fixture"},
                    json={"target": "KERMARIA-SRV-01.home.bzh", "shell": "powershell", "command": SECRET})
        self.assertEqual(response.status_code, 502)
        self.assertEqual(json.loads(logs.records[0].getMessage())["diagnostic"]["code"], "runner_exception")
        self.assertNotIn(SECRET, logs.records[0].getMessage())


if __name__ == "__main__":
    unittest.main()
