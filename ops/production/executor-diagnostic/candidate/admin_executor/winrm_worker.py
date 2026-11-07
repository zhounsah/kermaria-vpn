"""Short-lived PSRP worker: command and credential never appear in argv."""

import json
import os
import sys
from pathlib import Path

from pypsrp.client import Client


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
        error_class = next((cls.__name__ for cls in (TimeoutError, ConnectionError, OSError, ValueError)
                            if isinstance(exc, cls)), "Other")
        sys.stderr.write(json.dumps({"stage": stage, "error_class": error_class,
                                     "code": "worker_exception"}, separators=(",", ":")))
        return 1


raise SystemExit(main())
