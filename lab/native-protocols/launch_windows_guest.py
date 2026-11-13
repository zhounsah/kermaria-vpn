#!/usr/bin/env python3
"""Start ONE new offline QEMU/KVM Windows Server LAB_ONLY guest.

No Hyper-V, HOME.BZH, physical interface, NAT, DNS or firewall change.
The process owns the new sparse disk. Existing VM/disk names are refused.
"""
import argparse
import os
from pathlib import Path
import subprocess as sp
import sys

RUNTIME = Path("/mnt/c/Users/zhounsah/AppData/Local/KermariaVPN/BuildRuns/client-protocols-20261110/lab-runtime")
BASE = Path("/var/tmp/kvp-native-protocols-20261110")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--lab-only", required=True, action="store_true")
    parser.add_argument("--resume-lab-only", action="store_true")
    parser.add_argument("--trial-overlay", action="store_true")
    parser.add_argument("--trial-id", type=int, choices=range(2,100), default=2)
    args = parser.parse_args()
    if os.geteuid() != 0:
        raise SystemExit("KVM LAB root required")
    disk = RUNTIME / "windows-server2025-02.raw"
    if disk.exists() != args.resume_lab_only:
        raise SystemExit("Disk existence does not match explicit fresh/resume mode")
    # Separate mount AND network namespace. No network device is attached to guest.
    sp.run(["mount", "--make-rprivate", "/"], check=True)
    mount = BASE / "disk"
    sp.run(["mount", "-o", "loop,nosuid", str(RUNTIME / "lab.ext4"), str(mount)], check=True)
    try:
        sp.run([str(mount / "template/usr/bin/genisoimage"), "-quiet", "-J", "-R", "-V", "KVPN_LAB_SETUP", "-o",
                str(RUNTIME / "windows-setup-02.iso"), str(RUNTIME / "windows-setup-02")], check=True)
    finally:
        sp.run(["umount", str(mount)], check=True)
    if not args.resume_lab_only:
        with disk.open("xb") as output:
            output.truncate(64 * 1024**3)
    active_disk = RUNTIME / f"windows-trial-{args.trial_id:02}.qcow2" if args.trial_overlay else disk
    if args.trial_overlay and (not args.resume_lab_only or not active_disk.is_file()):
        raise SystemExit("Existing owned trial overlay and explicit resume required")
    disk_format = "qcow2" if args.trial_overlay else "raw"
    iso = Path("/mnt/d/ISO/SW_DVD9_Win_Srv_STD_CORE_2025_24H2.21_64Bit_French_DC_STD_MLF_X24-33612.ISO")
    command = ["/usr/bin/qemu-system-x86_64", "-name", "KVP-NATIVE-LAB-20261110", "-machine", "q35,accel=kvm",
               "-uuid", (RUNTIME / "windows-machine-id.txt").read_text().strip(), "-cpu", "host", "-m", "4096", "-smp", "2", "-display", "none", "-vga", "std", "-nic", "none",
               "-device", "pcie-root-port,id=kvpport,chassis=1,slot=1",
               "-boot", "order=c,menu=off" if args.resume_lab_only else "once=d,menu=off", "-drive", f"file={active_disk},format={disk_format},if=ide,index=0",
               "-drive", f"file={iso},media=cdrom,if=ide,index=2,readonly=on",
               "-drive", f"file={RUNTIME / 'windows-setup-02.iso'},media=cdrom,if=ide,index=3,readonly=on",
               "-qmp", f"unix:{BASE / 'windows-qmp.sock'},server=on,wait=off",
               "-serial", f"file:{RUNTIME / 'windows-serial-02.log'}", "-monitor", "none"]
    log = (RUNTIME / "windows-qemu-02.log").open("wb")
    process = sp.Popen(command, stdout=log, stderr=log)
    (BASE / "windows-qemu.pid").write_text(str(process.pid))
    print(f"LAB_ONLY offline Windows guest PID={process.pid}; no NIC", flush=True)
    try:
        sys.exit(process.wait())
    except KeyboardInterrupt:
        process.terminate()
        process.wait(timeout=20)
