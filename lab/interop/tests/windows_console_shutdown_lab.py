#!/usr/bin/env python3
"""LAB_ONLY: actual Windows console Ctrl+C, two UDP sockets and process exit."""
import ctypes
import os
import queue
import socket
import subprocess
import sys
import threading
from pathlib import Path


def worker(server: str, base: Path):
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    handler_type = ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_uint)
    handler = handler_type(lambda event: event == 0)
    if not kernel.SetConsoleCtrlHandler(handler, True):
        raise ctypes.WinError(ctypes.get_last_error())
    env = {k: v for k, v in os.environ.items() if not k.startswith("KVPN_LAB_")}
    env.update(KVPN_LAB_POLICY_ORGANIZATION="lab-org",
               KVPN_LAB_POLICY_STATE=str(base / "policy-journal"),
               KVPN_LAB_POLICY_JOURNAL_KEY=str(base / "journal-key.bin"))
    args = [server, "127.0.0.1:0", *(str(base / p) for p in
            ("server.der", "server.key.der", "ca.der", "policy.json", "policy.sig", "public.bin")),
            "--second-listen", "127.0.0.2:0"]
    process = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
    try:
        output = queue.Queue()
        threading.Thread(target=lambda: [output.put(line.strip()) for line in process.stdout], daemon=True).start()
        first, second = output.get(timeout=8), output.get(timeout=8)
        if not first.startswith("LAB_ONLY READY 127.0.0.1:") or not second.startswith("LAB_ONLY LISTEN 127.0.0.2:"):
            raise RuntimeError("échec des deux écoutes : " + first + " " + second)
        endpoints = [("127.0.0.1", int(first.rsplit(":", 1)[1])),
                     ("127.0.0.2", int(second.rsplit(":", 1)[1]))]
        netstat = subprocess.check_output(["netstat", "-ano", "-p", "udp"], text=True, errors="replace")
        lines = [line.split() for line in netstat.splitlines()]
        for ip, port in endpoints:
            if not any(len(line) >= 4 and line[0] == "UDP" and line[1] == f"{ip}:{port}"
                       and line[-1] == str(process.pid) for line in lines):
                raise RuntimeError("écoute UDP du PID non observée")
        if not kernel.GenerateConsoleCtrlEvent(0, 0):
            raise ctypes.WinError(ctypes.get_last_error())
        code = process.wait(timeout=10)
        if code != 0:
            raise RuntimeError(f"sortie serveur {code}: {process.stderr.read()}")
        netstat = subprocess.check_output(["netstat", "-ano", "-p", "udp"], text=True, errors="replace")
        lines = [line.split() for line in netstat.splitlines()]
        for ip, port in endpoints:
            if any(len(line) >= 4 and line[0] == "UDP" and line[1] == f"{ip}:{port}"
                   and line[-1] == str(process.pid) for line in lines):
                raise RuntimeError("écoute UDP persistante")
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
                probe.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
                probe.bind((ip, port))
        print(f"PASS CTRL_C pid={process.pid} sockets=2 exit=0 rebinding=2", flush=True)
    finally:
        if process.poll() is None:
            process.kill()
            process.wait()


if __name__ == "__main__":
    if os.name != "nt" or len(sys.argv) not in (3, 4):
        raise SystemExit("Usage: windows_console_shutdown_lab.py SERVER PROTECTED_DIR")
    if len(sys.argv) == 4 and sys.argv[3] == "--worker":
        worker(sys.argv[1], Path(sys.argv[2]))
    else:
        startup = subprocess.STARTUPINFO()
        startup.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        startup.wShowWindow = 0
        result = subprocess.run([sys.executable, __file__, sys.argv[1], sys.argv[2], "--worker"],
                                creationflags=subprocess.CREATE_NEW_CONSOLE, startupinfo=startup,
                                capture_output=True, text=True, timeout=30)
        print(result.stdout, end="")
        if result.returncode:
            print(result.stderr, file=sys.stderr, end="")
            raise SystemExit(result.returncode)
