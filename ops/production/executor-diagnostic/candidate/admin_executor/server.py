from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import re
import sys
import time
import uuid
from pathlib import Path
from typing import Any

import jwt
from jwt import PyJWKClient
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route


logging.basicConfig(level=logging.INFO, format="%(message)s")
audit = logging.getLogger("home_bzh_admin.audit")
TARGET_PATTERN = re.compile(r"^(?:(?:KERMARIA-SRV-[0-9]{2}|RDC-[0-9]{2})\.home\.bzh|KERMARIA-SRV-[0-9]{2}\.culturevap\.home\.bzh)$", re.I)
MAX_COMMAND_BYTES = 8192
MAX_OUTPUT_CHARS = 32768
EXECUTION_TIMEOUT = 60


class Settings:
    def __init__(self) -> None:
        self.issuer = os.environ["ADMIN_OAUTH_ISSUER"]
        self.jwks_url = os.environ["ADMIN_OAUTH_JWKS_URL"]
        self.audience = os.environ["ADMIN_OAUTH_AUDIENCE"]
        self.allowed_subjects = frozenset(v.strip() for v in os.environ["ADMIN_ALLOWED_SUBJECTS"].split(",") if v.strip())
        self.windows_user = os.environ["ADMIN_WINDOWS_USER"]
        self.windows_password_file = os.environ["ADMIN_WINDOWS_PASSWORD_FILE"]
        self.ssh_key = os.environ["ADMIN_SSH_KEY_FILE"]
        self.known_hosts = os.environ["ADMIN_KNOWN_HOSTS_FILE"]
        self.cert_dir = Path(os.environ["ADMIN_CERT_DIR"])
        self.targets = json.loads(Path(os.environ["ADMIN_TARGETS_FILE"]).read_text(encoding="utf-8"))
        self.canonical_targets = {name.casefold(): name for name in self.targets}
        self.short_targets: dict[str, str | None] = {}
        for name in self.targets:
            short_name = name.split(".", 1)[0].casefold()
            if short_name in self.short_targets:
                self.short_targets[short_name] = None
            else:
                self.short_targets[short_name] = name
        if not self.allowed_subjects or not isinstance(self.targets, dict):
            raise ValueError("Admin authorization and targets must be explicit")
        for host, target in self.targets.items():
            transport = target if isinstance(target, str) else target.get("transport") if isinstance(target, dict) else None
            port = 5986 if isinstance(target, str) else target.get("port", 5986) if isinstance(target, dict) else None
            if not TARGET_PATTERN.fullmatch(host) or transport not in ("windows", "linux"):
                raise ValueError("Admin target configuration contains an invalid entry")
            if not isinstance(port, int) or isinstance(port, bool) or not (1 <= port <= 65535):
                raise ValueError("Admin target port is invalid")
            if transport == "linux" and port != 5986:
                raise ValueError("Linux target port override is unsupported")
            if transport == "windows" and not (self.cert_dir / (host + ".pem")).is_file():
                raise ValueError("Missing pinned WinRM certificate")
        for file in (self.ssh_key, self.known_hosts):
            if not Path(file).is_file():
                raise ValueError("Missing SSH identity or host key file")
        if not Path(self.windows_password_file).is_file():
            raise ValueError("Missing Windows credential file")


settings = Settings()
jwks = PyJWKClient(settings.jwks_url, cache_jwk_set=True, lifespan=300)


async def verify(bearer: str) -> str | None:
    try:
        key = await asyncio.to_thread(jwks.get_signing_key_from_jwt, bearer)
        claims = jwt.decode(bearer, key.key, algorithms=["RS256"],
                            issuer=settings.issuer, audience=settings.audience,
                            options={"require": ["exp", "iat", "iss", "aud", "sub"]}, leeway=30)
        subject = str(claims["sub"])
        scopes = claims.get("scope", "").split()
        if subject not in settings.allowed_subjects or "home_bzh:admin:execute" not in scopes:
            return None
        return subject
    except (jwt.PyJWTError, ValueError, TypeError, OSError, KeyError):
        return None


class ExecutorDiagnostic(Exception):
    def __init__(self, stage: str, error_class: str, code: str):
        self.stage, self.error_class, self.code = stage, error_class, code


def worker_diagnostic(raw: bytes) -> tuple[str, str, str]:
    # Never copy arbitrary worker stderr into an audit event.
    allowed_stages = {"input", "credential", "client_init", "remote_execute", "result"}
    allowed_classes = {"OSError", "ValueError", "TimeoutError", "ConnectionError", "Other",
                       "RequestsConnectionError", "RequestsConnectTimeout", "RequestsReadTimeout",
                       "RequestsTimeout", "RequestsSSLError", "RequestsProxyError", "RequestsHTTPError"}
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


async def run_windows(host: str, command: str, port: int = 5986) -> dict[str, Any]:
    process = await asyncio.create_subprocess_exec(
        sys.executable, "-m", "admin_executor.winrm_worker",
        stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        stdout, worker_stderr = await asyncio.wait_for(process.communicate(
            json.dumps({"host": host, "command": command, "port": port}).encode("utf-8")),
            timeout=EXECUTION_TIMEOUT)
    except TimeoutError:
        process.kill()
        await process.wait()
        return {"exit_code": None, "timed_out": True, "stdout": "", "stderr": ""}
    if process.returncode != 0:
        raise ExecutorDiagnostic(*worker_diagnostic(worker_stderr))
    result = json.loads(stdout)
    if not isinstance(result, dict):
        raise RuntimeError("Windows command result has an invalid shape")
    return result


async def run_linux(host: str, command: str) -> dict[str, Any]:
    process = await asyncio.create_subprocess_exec(
        "ssh", "-F", "/dev/null", "-T", "-i", settings.ssh_key,
        "-o", f"UserKnownHostsFile={settings.known_hosts}",
        "-o", "StrictHostKeyChecking=yes", "-o", "IdentitiesOnly=yes",
        "-o", "BatchMode=yes", "-o", "ConnectTimeout=5",
        f"svc_mcp_admin@{host.lower()}", "sudo", "-n", "bash", "-s",
        stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        stdout_bytes, stderr_bytes = await asyncio.wait_for(process.communicate(command.encode("utf-8")),
                                                             timeout=EXECUTION_TIMEOUT)
    except TimeoutError:
        process.kill()
        await process.wait()
        return {"exit_code": None, "timed_out": True, "stdout": "", "stderr": ""}
    stdout = stdout_bytes.decode("utf-8", "replace")
    stderr = stderr_bytes.decode("utf-8", "replace")
    return {"exit_code": process.returncode, "stdout": stdout[:MAX_OUTPUT_CHARS],
            "stderr": stderr[:MAX_OUTPUT_CHARS],
            "stdout_truncated": len(stdout) > MAX_OUTPUT_CHARS,
            "stderr_truncated": len(stderr) > MAX_OUTPUT_CHARS}


async def healthz(_: Request) -> JSONResponse:
    return JSONResponse({"status": "running"})


async def execute(request: Request) -> JSONResponse:
    header = request.headers.get("authorization", "")
    token = header[7:] if header.lower().startswith("bearer ") else ""
    subject = await verify(token) if token else None
    if not subject:
        return JSONResponse({"error": "unauthorized"}, status_code=401)
    body = bytearray()
    async for chunk in request.stream():
        body.extend(chunk)
        if len(body) > 16384:
            return JSONResponse({"error": "request_too_large"}, status_code=413)
    try:
        data = json.loads(body)
    except (ValueError, UnicodeDecodeError):
        return JSONResponse({"error": "invalid_json"}, status_code=400)
    if not isinstance(data, dict):
        return JSONResponse({"error": "invalid_request"}, status_code=400)
    host = data.get("target")
    command = data.get("command")
    shell = data.get("shell")
    if not isinstance(host, str) or not isinstance(command, str) or not isinstance(shell, str):
        audit.info(json.dumps({"event": "admin_rejected", "reason": "invalid_parameters", "subject": subject}, separators=(",", ":")))
        return JSONResponse({"error": "invalid_parameters"}, status_code=400)
    requested_host = host.strip().rstrip(".")
    host = (settings.canonical_targets.get(requested_host.casefold())
            or settings.short_targets.get(requested_host.casefold())
            or requested_host)
    shell = shell.strip().lower()
    target = settings.targets.get(host)
    transport = target if isinstance(target, str) else target.get("transport") if isinstance(target, dict) else None
    if not transport or shell != ("powershell" if transport == "windows" else "bash"):
        audit.info(json.dumps({"event": "admin_rejected", "reason": "target_or_shell_unavailable", "subject": subject,
                               "target": host[:80], "shell": shell[:32], "target_configured": bool(transport)}, separators=(",", ":")))
        return JSONResponse({"error": "target_or_shell_unavailable"}, status_code=400)
    if not command.strip() or len(command.encode("utf-8")) > MAX_COMMAND_BYTES:
        audit.info(json.dumps({"event": "admin_rejected", "reason": "command_length_invalid", "subject": subject,
                               "target": host, "shell": shell, "command_bytes": len(command.encode("utf-8"))}, separators=(",", ":")))
        return JSONResponse({"error": "command_length_invalid"}, status_code=400)
    started = time.monotonic()
    digest = hashlib.sha256(command.encode("utf-8")).hexdigest()[:20]
    correlation_id = uuid.uuid4().hex
    diagnostic = None
    outcome = "error"
    try:
        if transport == "windows":
            port = target.get("port", 5986) if isinstance(target, dict) else 5986
            result = await run_windows(host, command, port)
        else:
            result = await run_linux(host, command)
        outcome = "ok"
        return JSONResponse({"target": host, "shell": shell, **result})
    except Exception as exc:
        if isinstance(exc, ExecutorDiagnostic):
            stage, error_class, code = exc.stage, exc.error_class, exc.code
        else:
            stage = "windows_runner" if transport == "windows" else "linux_runner"
            error_class = next((cls.__name__ for cls in (TimeoutError, ConnectionError, OSError, ValueError)
                                if isinstance(exc, cls)), "Other")
            code = "runner_exception"
        diagnostic = {"stage": stage, "error_class": error_class, "code": code}
        return JSONResponse({"error": "execution_failed", "target": host,
                             "correlation_id": correlation_id}, status_code=502)
    finally:
        audit.info(json.dumps({"event": "admin_command", "subject": subject, "target": host,
                               "shell": shell, "command_sha256_prefix": digest,
                               "correlation_id": correlation_id, "diagnostic": diagnostic, "outcome": outcome, "duration_ms": round((time.monotonic()-started)*1000)},
                              separators=(",", ":")))


app = Starlette(routes=[Route("/healthz", healthz, methods=["GET"]),
                        Route("/execute", execute, methods=["POST"])])
