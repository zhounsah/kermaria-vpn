"""Bounded benchmark listeners for the dedicated Hyper-V LAB_ONLY Linux guest."""
import argparse
import json
import os
from pathlib import Path
import signal
import sys
import threading
import time
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "native-protocols"))
from speedtest_server import SpeedServer


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lab-only", action="store_true", required=True)
    parser.add_argument("--machine-id", type=uuid.UUID, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--minutes", type=int, default=30)
    args = parser.parse_args()
    actual = uuid.UUID(Path("/sys/class/dmi/id/product_uuid").read_text().strip())
    manufacturer = Path("/sys/class/dmi/id/sys_vendor").read_text().strip()
    model = Path("/sys/class/dmi/id/product_name").read_text().strip()
    memory = int(next(line.split()[1] for line in Path("/proc/meminfo").read_text().splitlines() if line.startswith("MemTotal:"))) * 1024
    if (os.geteuid() != 0 or actual != args.machine_id or manufacturer != "Microsoft Corporation"
            or model != "Virtual Machine" or os.cpu_count() != 8 or not 3.5 * 1024**3 <= memory <= 4.1 * 1024**3
            or not 1 <= args.minutes <= 60):
        raise RuntimeError("Dedicated 8 CPU / 4 GiB LAB_ONLY guest identity rejected")
    records, lock = [], threading.Lock()
    stop = threading.Event()
    for event in (signal.SIGINT, signal.SIGTERM):
        signal.signal(event, lambda *_: stop.set())
    listeners = []
    resources = {"smbiosUuid": str(actual), "logicalProcessors": os.cpu_count(), "memoryBytes": memory}

    def save():
        with lock:
            body = {"scope": "LAB_ONLY_HYPERV_GUEST", "resources": resources, "speedtests": list(records)}
        temporary = args.output.with_suffix(args.output.suffix + ".tmp")
        temporary.write_text(json.dumps(body, indent=2))
        temporary.replace(args.output)

    try:
        for protocol, subnet in [("baseline", "198.18.90"), ("wireguard", "10.254.86"),
                                 ("ikev2", "10.254.84"), ("l2tp_ipsec", "10.254.85")]:
            listeners.append(SpeedServer(subnet + ".1", subnet + ".2", protocol, records, lock))
        deadline = time.monotonic() + args.minutes * 60
        while not stop.wait(1) and time.monotonic() < deadline:
            save()
    finally:
        for listener in listeners:
            listener.close()
        save()


if __name__ == "__main__":
    main()
