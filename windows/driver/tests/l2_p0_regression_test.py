"""LAB_ONLY: compare live sources with a Git baseline; never modify live sources.

Run under Linux/WSL with cc, pthreads, ASan and UBSan installed:
    python3 windows/driver/tests/l2_p0_regression_test.py
All scratch files and evidence are confined to .build/l2-p0 in the project.
"""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import os
import shutil
import subprocess
import sys
import tempfile

PROJECT = Path(__file__).resolve().parents[3]
OUT = PROJECT / ".build" / "l2-p0"
BASE = "b3d0338ff1fc639bc1c2dd877fc59cc692f19808"
KERNEL = ("ndis_effect_trial_lab.h", "kvp_session_state_lab.c", "ndis_queue_lab.c")
BASE_CASES = {
    "renew-tx-queued": ("TX_PULL queued status_windows=0xC0000022", "result==STATUS_SUCCESS"),
    "renew-tx-race": ("TX_PULL status_windows=0xC0000022", "tx_thread_status=="),
    "renew-rx-pending": ("RX_PUSH status_windows=0x00000000", "receive_calls==alive"),
}
CURRENT = ("renew-tx-queued", "renew-tx-race", "renew-flow-12", "renew-rx-pending", "renew-rx-old-deadline",
           "renew-effect-identity", "renew-rx-expire", "renew-rx-pause", "renew-rx-revoke",
           "renew-rx-cleanup", "release")
GIT = "git"


def git(*args):
    return subprocess.check_output([GIT, *args], cwd=PROJECT)


def run_case(name, harness, cases, env):
    command = [sys.executable, "-u", str(harness), *cases]
    result = subprocess.run(command, cwd=PROJECT, env=env, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True, timeout=150)
    evidence = ("SIMULATION LAB_ONLY; source=" + name + "\n"
                + "command=" + " ".join(command) + "\n"
                + result.stdout + "\nprocess_exit=" + str(result.returncode) + "\n")
    (OUT / ("runner-" + name + ".log")).write_text(evidence, encoding="utf-8")
    return result


def main():
    global GIT
    # A Windows-created worktree may contain an absolute C: gitdir that Linux
    # Git cannot resolve. Use Windows Git through WSL interop in that case.
    probe = subprocess.run([GIT, "rev-parse", "--git-dir"], cwd=PROJECT,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if probe.returncode and shutil.which("git.exe"):
        GIT = "git.exe"
    OUT.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env["TMPDIR"] = str(OUT)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    with tempfile.TemporaryDirectory(prefix="l2-baseline-", dir=OUT) as temp:
        copy_root = Path(temp)
        tracked = git("ls-files", "-z", "--", "windows/driver").split(b"\0")
        for raw in tracked:
            if not raw:
                continue
            path = Path(os.fsdecode(raw))
            source = PROJECT / path
            if source.is_file():
                dest = copy_root / path
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(source, dest)
        for name in KERNEL:
            relative = "windows/driver/" + name
            (copy_root / relative).write_bytes(git("show", BASE + ":" + relative))
        baseline = copy_root / "windows/driver/tests/trial_effect_producers_test.py"
        current = PROJECT / "windows/driver/tests/trial_effect_producers_test.py"
        jobs = [("baseline-" + case, baseline, (case,)) for case in BASE_CASES]
        jobs.append(("current", current, CURRENT))
        with ThreadPoolExecutor(max_workers=4) as pool:
            futures = {name: pool.submit(run_case, name, harness, cases, env)
                       for name, harness, cases in jobs}
            results = {name: future.result() for name, future in futures.items()}
        for case, (marker, assertion) in BASE_CASES.items():
            result = results["baseline-" + case]
            output = result.stdout
            if not (result.returncode != 0 and marker in output and "Assertion `" in output
                    and assertion in output and "Signals.SIGABRT: 6" in output):
                raise RuntimeError("baseline runtime failure not proven: " + case)
            if case == "renew-rx-pending" and "worker_indications=0" not in output:
                raise RuntimeError("baseline RX drop not proven")
            print("PASS baseline expected runtime failure:", case, flush=True)
        result = results["current"]
        if result.returncode or any("PASS LAB_ONLY private effect probe: " + case not in result.stdout
                                    for case in CURRENT):
            raise RuntimeError("current regression suite failed; inspect runner-current.log")
        print("PASS current targeted suite; SIMULATION LAB_ONLY, no native qualification", flush=True)


if __name__ == "__main__":
    main()
