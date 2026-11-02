#!/usr/bin/env python3
"""LAB_ONLY: Windows process applies signed revision 2 then rejects revision 1."""
import hashlib
import os
import queue
import subprocess
import sys
import threading
import time
from pathlib import Path


def main(server, base):
    if os.name != "nt":
        raise RuntimeError("Windows requis")
    base = Path(base)
    policy, signature = base / "policy.json", base / "policy.sig"
    old_doc, old_sig = policy.read_bytes(), signature.read_bytes()
    next_doc, next_sig = (base / "policy-rev-2.json").read_bytes(), (base / "policy-rev-2.sig").read_bytes()
    env = {k: v for k, v in os.environ.items() if not k.startswith("KVPN_LAB_")}
    env.update(KVPN_LAB_POLICY_ORGANIZATION="lab-org", KVPN_LAB_POLICY_STATE=str(base / "policy-journal"),
               KVPN_LAB_POLICY_JOURNAL_KEY=str(base / "journal-key.bin"))
    args = [server, "127.0.0.1:0", *(str(base / p) for p in
            ("server.der", "server.key.der", "ca.der", "policy.json", "policy.sig", "public.bin")),
            "--second-listen", "127.0.0.2:0"]
    events = queue.Queue()
    process = subprocess.Popen(args, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               text=True, creationflags=subprocess.CREATE_NO_WINDOW)
    threading.Thread(target=lambda: [events.put(line) for line in process.stderr], daemon=True).start()

    def ready(child):
        lines = queue.Queue()
        threading.Thread(target=lambda: [lines.put(line) for line in child.stdout], daemon=True).start()
        return lines.get(timeout=8).startswith("LAB_ONLY READY ") and lines.get(timeout=8).startswith("LAB_ONLY LISTEN ")

    def event(name):
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            try:
                if f'"event":"{name}"' in events.get(timeout=0.5):
                    return
            except queue.Empty:
                pass
        raise RuntimeError(f"événement absent : {name}")

    def publish(doc, sig):
        # Separate writes deliberately exercise rejection of any transient mismatch.
        signature.write_bytes(sig)
        policy.write_bytes(doc)

    try:
        if not ready(process):
            raise RuntimeError("serveur non prêt")
        publish(next_doc, next_sig)
        event("policy_applied")
        publish(old_doc, old_sig)
        event("policy_update_refused")
    finally:
        if process.poll() is None:
            process.terminate()
        process.wait(timeout=10)
    journal_hash = hashlib.sha256((base / "policy-journal").read_bytes()).digest()
    rejected = subprocess.run(args, env=env, capture_output=True, text=True, timeout=10,
                              creationflags=subprocess.CREATE_NO_WINDOW)
    if rejected.returncode == 0 or "startup_failed" not in rejected.stderr or "LAB_ONLY READY" in rejected.stdout:
        raise RuntimeError("ancien document accepté au redémarrage")
    if hashlib.sha256((base / "policy-journal").read_bytes()).digest() != journal_hash:
        raise RuntimeError("journal modifié par le rejeu refusé")
    publish(next_doc, next_sig)
    resumed = subprocess.Popen(args, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               text=True, creationflags=subprocess.CREATE_NO_WINDOW)
    try:
        if not ready(resumed):
            raise RuntimeError("redémarrage avec révision 2 refusé")
    finally:
        resumed.terminate()
        resumed.wait(timeout=10)
    print("PASS WINDOWS policy_rev=2 live_apply=1 rollback_live=denied rollback_restart=denied journal_unchanged=1 restart_rev2=ok")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit("Usage: windows_policy_replay_lab.py SERVER PROTECTED_DIR")
    main(sys.argv[1], sys.argv[2])
