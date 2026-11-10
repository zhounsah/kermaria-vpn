#!/usr/bin/env python3
"""LAB_ONLY : capture PCAP bornée d'une interface explicite du namespace."""

import socket
import struct
import sys
import time


def main() -> None:
    if len(sys.argv) != 4 or not sys.argv[1].startswith("kvp"):
        raise SystemExit("Usage : capturer-ethernet.py INTERFACE_KVP FICHIER_PCAP SECONDES")
    interface, path, duration = sys.argv[1], sys.argv[2], float(sys.argv[3])
    if not 0 < duration <= 30:
        raise SystemExit("durée de capture invalide")
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
    sock.bind((interface, 0))
    sock.settimeout(0.2)
    deadline = time.monotonic() + duration
    count = 0
    with open(path, "wb") as output:
        output.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        output.flush()
        while time.monotonic() < deadline and count < 500:
            try:
                frame = sock.recv(65535)
            except socket.timeout:
                continue
            if len(frame) < 14:
                continue
            now = time.time()
            seconds = int(now)
            micros = int((now - seconds) * 1_000_000)
            output.write(struct.pack("<IIII", seconds, micros, len(frame), len(frame)))
            output.write(frame)
            output.flush()
            count += 1
    sock.close()
    print(f"LAB_ONLY : {count} trames capturées sur {interface}")


if __name__ == "__main__":
    main()
