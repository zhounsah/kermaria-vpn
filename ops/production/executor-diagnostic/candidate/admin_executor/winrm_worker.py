"""Short-lived PSRP worker: command and credential never appear in argv."""

import json
import os
import sys
from pathlib import Path

from pypsrp.client import Client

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


def main() -> int:
    stage = "input"
    try:
        payload = json.loads(sys.stdin.buffer.read(16384))
        host = payload["host"]
        command = payload["command"]
        port = payload.get("port", 5986)
        stage = "credential"
        cert = Path(os.environ["ADMIN_CERT_DIR"]) / (host + ".pem")
        password = Path(os.environ["ADMIN_WINDOWS_PASSWORD_FILE"]).read_text(encoding="utf-8").strip()
        stage = "client_init"
        with Client(host, username=os.environ["ADMIN_WINDOWS_USER"], password=password,
                    ssl=True, port=port, auth="ntlm", encryption="always", no_proxy=True,
                    cert_validation=str(cert), connection_timeout=5, read_timeout=30) as client:
            stage = "remote_execute"
            output, streams, had_errors = client.execute_ps(command)
        stage = "result"
        stdout = output if isinstance(output, str) else "\n".join(str(item) for item in output)
        errors = streams.error
        stderr = errors if isinstance(errors, str) else "\n".join(str(item) for item in errors)
        result = {"exit_code": 1 if had_errors else 0,
                  "stdout": stdout[:32768], "stderr": stderr[:32768],
                  "stdout_truncated": len(stdout) > 32768,
                  "stderr_truncated": len(stderr) > 32768}
        sys.stdout.write(json.dumps(result, separators=(",", ":")))
        return 0
    except Exception as exc:
        error_class = safe_error_class(exc)
        sys.stderr.write(json.dumps({"stage": stage, "error_class": error_class,
                                     "code": "worker_exception"}, separators=(",", ":")))
        return 1


raise SystemExit(main())
