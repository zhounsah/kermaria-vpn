#!/usr/bin/env python3
"""Create a fresh owned qcow2 trial only after the reference guest has stopped."""
import argparse
import os
import time
from pathlib import Path
from run_linux_lab import BASE, RUNTIME, run

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--lab-only", required=True, action="store_true")
    parser.add_argument("--trial-id", required=True, type=int, choices=range(2, 100))
    args = parser.parse_args()
    pid_file = BASE / "windows-qemu.pid"
    if pid_file.exists():
        pid = int(pid_file.read_text())
        cmd = Path(f"/proc/{pid}/cmdline")
        deadline = time.monotonic() + 45
        while cmd.exists() and b"qemu-system-x86_64" in cmd.read_bytes():
            if time.monotonic() >= deadline:
                raise RuntimeError("Guest still running; overlay creation refused")
            time.sleep(0.5)
    target = RUNTIME / f"windows-trial-{args.trial_id:02}.qcow2"
    if target.exists():
        raise RuntimeError("Existing trial refused")
    run(["mount", "--make-rprivate", "/"])
    root = BASE / "disk"
    run(["mount", "-o", "loop,nosuid", RUNTIME / "lab.ext4", root])
    try:
        environment = dict(os.environ, LD_LIBRARY_PATH=str(root / "template/usr/lib/x86_64-linux-gnu"))
        import subprocess
        subprocess.run([str(root / "template/usr/bin/qemu-img"), "create", "-f", "qcow2", "-F", "raw", "-b",
                        str(RUNTIME / "windows-server2025-02.raw"), str(target)], env=environment, check=True)
        print("LAB_ONLY fresh trial; stopped reference disk retained")
    finally:
        run(["umount", root])
