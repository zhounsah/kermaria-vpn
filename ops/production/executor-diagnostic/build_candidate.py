"""Prépare une copie de revue depuis la source locale identifiée, jamais en place."""
from pathlib import Path
import difflib
import hashlib

root = Path(__file__).resolve().parent
source = Path(r"C:\Users\zhounsah\Documents\Codex\2026-10-25\plugin-creator-plugin-plugin-creator-openai-2\work\home-bzh-admin-executor\admin_executor")
expected = "da2ff95fa8ca1c10530dec845cc1408d8fe0a418c871ab2eefcfe67121cf7e2a"
assert hashlib.sha256((source / "server.py").read_bytes()).hexdigest() == expected
assert hashlib.sha256((source / "winrm_worker.py").read_bytes()).hexdigest() == "107a7b60dcada204d2974f57fa178787f076d4c627b4377faf9b77b5b74e819b"
original = {name: (source / name).read_text(encoding="utf-8") for name in ("server.py", "winrm_worker.py")}
server = original["server.py"].replace("import time\n", "import time\nimport uuid\n")
server = server.replace("async def run_windows(", '''class ExecutorDiagnostic(Exception):
    def __init__(self, stage: str, error_class: str, code: str):
        self.stage, self.error_class, self.code = stage, error_class, code


def worker_diagnostic(raw: bytes) -> tuple[str, str, str]:
    # Never copy arbitrary worker stderr into an audit event.
    allowed_stages = {"input", "credential", "client_init", "remote_execute", "result"}
    allowed_classes = {"OSError", "ValueError", "TimeoutError", "ConnectionError", "Other"}
    allowed_codes = {"worker_exception"}
    try:
        data = json.loads(raw) if len(raw) <= 512 else None
        if (isinstance(data, dict) and set(data) == {"stage", "error_class", "code"}
                and data["stage"] in allowed_stages and data["error_class"] in allowed_classes
                and data["code"] in allowed_codes):
            return data["stage"], data["error_class"], data["code"]
    except (ValueError, UnicodeDecodeError, TypeError):
        pass
    return "worker", "Other", "worker_failed"


async def run_windows(''')
server = server.replace('stdout, _ = await asyncio.wait_for(process.communicate(', 'stdout, worker_stderr = await asyncio.wait_for(process.communicate(')
server = server.replace('raise RuntimeError("Windows remote execution failed")', 'raise ExecutorDiagnostic(*worker_diagnostic(worker_stderr))')
server = server.replace('    outcome = "error"\n    try:', '    correlation_id = uuid.uuid4().hex\n    diagnostic = None\n    outcome = "error"\n    try:')
server = server.replace('    except Exception:\n        return JSONResponse({"error": "execution_failed", "target": host}, status_code=502)', '''    except Exception as exc:
        if isinstance(exc, ExecutorDiagnostic):
            stage, error_class, code = exc.stage, exc.error_class, exc.code
        else:
            stage = "windows_runner" if transport == "windows" else "linux_runner"
            error_class = next((cls.__name__ for cls in (TimeoutError, ConnectionError, OSError, ValueError)
                                if isinstance(exc, cls)), "Other")
            code = "runner_exception"
        diagnostic = {"stage": stage, "error_class": error_class, "code": code}
        return JSONResponse({"error": "execution_failed", "target": host,
                             "correlation_id": correlation_id}, status_code=502)''')
server = server.replace('"shell": shell, "command_sha256_prefix": digest,\n                               "outcome": outcome,', '"shell": shell, "command_sha256_prefix": digest,\n                               "correlation_id": correlation_id, "diagnostic": diagnostic, "outcome": outcome,')
server = server.replace('allowed_classes = {"OSError", "ValueError", "TimeoutError", "ConnectionError", "Other"}', 'allowed_classes = {"OSError", "ValueError", "TimeoutError", "ConnectionError", "Other",\n                       "RequestsConnectionError", "RequestsConnectTimeout", "RequestsReadTimeout",\n                       "RequestsTimeout", "RequestsSSLError", "RequestsProxyError", "RequestsHTTPError"}')
worker = original["winrm_worker.py"].replace('from pypsrp.client import Client\n', '''from pypsrp.client import Client

try:
    from requests import exceptions as requests_exceptions
except ImportError:
    requests_exceptions = None


def safe_error_class(exc: Exception) -> str:
    # Exact type matching prevents arbitrary exception names from entering logs.
    if requests_exceptions is not None:
        for cls, label in ((requests_exceptions.ConnectTimeout, "RequestsConnectTimeout"),
                           (requests_exceptions.ReadTimeout, "RequestsReadTimeout"),
                           (requests_exceptions.Timeout, "RequestsTimeout"),
                           (requests_exceptions.SSLError, "RequestsSSLError"),
                           (requests_exceptions.ProxyError, "RequestsProxyError"),
                           (requests_exceptions.ConnectionError, "RequestsConnectionError"),
                           (requests_exceptions.HTTPError, "RequestsHTTPError")):
            if type(exc) is cls:
                return label
    return next((cls.__name__ for cls in (TimeoutError, ConnectionError, OSError, ValueError)
                 if isinstance(exc, cls)), "Other")
''')
worker = worker.replace('    try:\n        payload', '    stage = "input"\n    try:\n        payload')
worker = worker.replace('        cert = Path(', '        stage = "credential"\n        cert = Path(')
worker = worker.replace('        with Client(', '        stage = "client_init"\n        with Client(')
worker = worker.replace('            output, streams, had_errors = client.execute_ps(command)', '            stage = "remote_execute"\n            output, streams, had_errors = client.execute_ps(command)')
worker = worker.replace('        stdout = output if', '        stage = "result"\n        stdout = output if')
worker = worker.replace('    except Exception:\n        return 1', '''    except Exception as exc:
        error_class = safe_error_class(exc)
        sys.stderr.write(json.dumps({"stage": stage, "error_class": error_class,
                                     "code": "worker_exception"}, separators=(",", ":")))
        return 1''')
candidate = {"server.py": server, "winrm_worker.py": worker}
out = root / "candidate" / "admin_executor"
out.mkdir(parents=True, exist_ok=True)
(out / "__init__.py").write_text("", encoding="utf-8")
diff = []
for name, value in candidate.items():
    assert value != original[name]
    (out / name).write_text(value, encoding="utf-8", newline="\n")
    diff.extend(difflib.unified_diff(original[name].splitlines(keepends=True), value.splitlines(keepends=True),
                                    fromfile="a/admin_executor/" + name, tofile="b/admin_executor/" + name))
(root / "executor-diagnostic.patch").write_text("".join(diff), encoding="utf-8", newline="\n")
