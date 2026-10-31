#!/usr/bin/env python3
"""Vérifie hors ligne les PCAP et sorties d'un laboratoire TAP isolé."""

import json
import struct
import sys
from pathlib import Path


def frames(path: Path):
    with path.open("rb") as capture:
        header = capture.read(24)
        if len(header) != 24 or struct.unpack("<I", header[:4])[0] != 0xA1B2C3D4:
            raise ValueError(f"PCAP invalide : {path}")
        while record := capture.read(16):
            if len(record) != 16:
                raise ValueError(f"enregistrement tronqué : {path}")
            _, _, size, _ = struct.unpack("<IIII", record)
            if size > 65535:
                raise ValueError(f"trame trop longue : {path}")
            payload = capture.read(size)
            if len(payload) != size:
                raise ValueError(f"trame tronquée : {path}")
            yield payload


def count_tap(path: Path) -> dict[str, int]:
    counts = {"arp_request": 0, "arp_reply": 0, "icmp_echo_request": 0, "icmp_echo_reply": 0}
    for frame in frames(path):
        if len(frame) < 14:
            continue
        kind = int.from_bytes(frame[12:14], "big")
        if kind == 0x0806 and len(frame) >= 22:
            operation = int.from_bytes(frame[20:22], "big")
            if operation == 1:
                counts["arp_request"] += 1
            elif operation == 2:
                counts["arp_reply"] += 1
        elif kind == 0x0800 and len(frame) >= 34:
            ip = frame[14:]
            if ip[0] >> 4 == 4 and ip[9] == 1:
                offset = (ip[0] & 15) * 4
                if len(ip) > offset:
                    if ip[offset] == 8:
                        counts["icmp_echo_request"] += 1
                    elif ip[offset] == 0:
                        counts["icmp_echo_reply"] += 1
    return counts


def count_quic(path: Path) -> int:
    count = 0
    for frame in frames(path):
        if len(frame) < 42 or frame[12:14] != b"\x08\x00":
            continue
        ip = frame[14:]
        if ip[0] >> 4 != 4 or ip[9] != 17:
            continue
        offset = (ip[0] & 15) * 4
        if len(ip) >= offset + 4:
            ports = (int.from_bytes(ip[offset:offset + 2], "big"),
                     int.from_bytes(ip[offset + 2:offset + 4], "big"))
            if 44555 in ports:
                count += 1
    return count


def main() -> None:
    if len(sys.argv) != 2:
        raise SystemExit("Usage : analyser-preuves.py DOSSIER_PREUVES")
    root = Path(sys.argv[1])
    summary = json.loads((root / "summary.json").read_text(encoding="utf-8"))
    if summary.get("result") != "réussi" or summary.get("cleanup_complete") is not True:
        raise SystemExit("labo ou nettoyage non confirmé")
    if summary.get("cross_organization_denied") is not True:
        raise SystemExit("refus inter-organisation non confirmé")
    for label in ("a", "b"):
        if "2 received" not in (root / f"ping-{label}.txt").read_text(encoding="utf-8"):
            raise SystemExit(f"ping {label} non confirmé")
        counts = count_tap(root / f"tap-{label}.pcap")
        if not all(counts.values()):
            raise SystemExit(f"ARP/ICMP incomplet sur TAP {label} : {counts}")
        print(f"TAP {label} : {counts}")
        control = count_quic(root / f"quic-{label}.pcap")
        if control == 0:
            raise SystemExit(f"QUIC absent du lien de contrôle {label}")
        print(f"Contrôle {label} : {control} datagrammes UDP port 44555")
    print("LAB_ONLY : ping OS bidirectionnel, ARP/ICMP et QUIC capturés ; un seul noyau WSL")


if __name__ == "__main__":
    main()
