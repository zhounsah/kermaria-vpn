#!/bin/sh
# LAB_ONLY : namespace éphémère, jamais de bridge, veth, route ou NIC physique.
set -eu
command -v unshare >/dev/null
command -v python3 >/dev/null
command -v ip >/dev/null
unshare -n python3 - <<'PY'
import fcntl
import os
import struct
import subprocess

name = "kvplabprobe"
fd = os.open("/dev/net/tun", os.O_RDWR | os.O_NONBLOCK)
try:
    fcntl.ioctl(fd, 0x400454ca, struct.pack("16sH", name.encode(), 0x9002))
    subprocess.run(["ip", "-br", "link", "show", "dev", name], check=True)
finally:
    os.close(fd)
result = subprocess.run(["ip", "link", "show", "dev", name], capture_output=True)
if result.returncode == 0:
    raise SystemExit("Échec : interface encore présente après fermeture")
print("LAB_ONLY : interface TAP éphémère supprimée")
PY
