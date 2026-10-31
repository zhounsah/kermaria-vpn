#!/usr/bin/env python3
"""Valide les preuves enregistrées par deux VM QEMU Linux distinctes."""

import json
import runpy
import sys
from pathlib import Path


def main() -> None:
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "--routed"):
        raise SystemExit("Usage : analyser-preuves-vm.py DOSSIER_PREUVES [--routed]")
    root = Path(sys.argv[1])
    routed = len(sys.argv) == 3
    functions = runpy.run_path(str(Path(__file__).with_name("analyser-preuves.py")))
    count_tap = functions["count_tap"]
    count_quic = functions["count_quic"]
    frames = functions["frames"]
    processes = (root / "vm-processes.txt").read_text(encoding="utf-8")
    topology = (root / "host-topology.txt").read_text(encoding="utf-8")
    if "KVP-LAB-A" not in processes or "KVP-LAB-B" not in processes:
        raise SystemExit("deux processus QEMU distincts non prouvés")
    if "-netdev tap" not in processes or "readonly=on" not in processes:
        raise SystemExit("configuration VM isolée incomplète")
    if "kvpctlA" not in topology or "kvpctlB" not in topology or "default" in topology:
        raise SystemExit("topologie de contrôle invalide")
    denied = (root / "denied-vm.txt").read_text(encoding="utf-8")
    if "exit=1" not in denied or "tap-lookup-exit=2" not in denied:
        raise SystemExit("refus inter-organisation non prouvé")
    report = {"mode": "LAB_ONLY", "two_qemu_vms": True, "routed": routed, "results": {}}
    sides = [("a", "192.0.2.2", "192.0.3.2"), ("b", "192.0.3.2", "192.0.2.2")] if routed else [("a", "192.0.2.1", "192.0.2.2"), ("b", "192.0.2.2", "192.0.2.1")]
    if routed:
        shares = (root / "shares-isolation.txt").read_text(encoding="utf-8")
        if "VM A:" not in shares or "VM B:" not in shares or "journal-key" in shares or "server-key" in shares:
            raise SystemExit("partages invités non isolés")
    for label, own, peer in sides:
        interface = (root / f"interface-{label}.txt").read_text(encoding="utf-8")
        neighbors = (root / f"neigh-{label}.txt").read_text(encoding="utf-8")
        ping = (root / f"ping-{label}.txt").read_text(encoding="utf-8")
        kernel = (root / f"kernel-{label}.txt").read_text(encoding="utf-8")
        if own not in interface or "kvplab" not in interface or "UP" not in interface:
            raise SystemExit(f"TAP invité {label} non confirmé")
        gateway = ("192.0.2.1" if label == "a" else "192.0.3.1") if routed else peer
        gateway_mac = ("02:00:00:00:01:01" if label == "a" else "02:00:00:00:01:02") if routed else "02:00:00:00:00:0"
        if gateway not in neighbors or f"lladdr {gateway_mac}" not in neighbors:
            raise SystemExit(f"voisin ARP invité {label} absent")
        if routed:
            route = (root / f"route-{label}.txt").read_text(encoding="utf-8")
            network = "192.0.3.0/24" if label == "a" else "192.0.2.0/24"
            if f"{network} via {gateway}" not in route:
                raise SystemExit(f"route inter-sous-réseaux absente sur VM {label}")
            mac = bytes.fromhex(gateway_mac.replace(":", ""))
            peer_ip = bytes(map(int, peer.split(".")))
            own_ip = bytes(map(int, own.split(".")))
            if not any(len(f) >= 42 and f[12:14] == b"\x08\x00" and f[6:12] == mac and f[22] == 63 and f[26:30] == peer_ip and f[30:34] == own_ip and f[23] == 1 for f in frames(root / f"tap-{label}.pcap")):
                raise SystemExit(f"trame routée TTL=63/MAC routeur absente sur VM {label}")
        if "3 packets transmitted, 3 packets received, 0% packet loss" not in ping:
            raise SystemExit(f"ping OS invité {label} non confirmé")
        if "Alpine" not in kernel:
            raise SystemExit(f"noyau invité {label} non identifié")
        tap = count_tap(root / f"tap-{label}.pcap")
        if not all(tap.values()):
            raise SystemExit(f"ARP/ICMP manquant sur TAP {label} : {tap}")
        quic = count_quic(root / f"quic-{label}.pcap")
        if quic == 0:
            raise SystemExit(f"UDP QUIC absent de la liaison {label}")
        report["results"][label] = {"ping": "3/3", "tap": tap, "quic_udp": quic}
        print(f"VM {label.upper()} : ping 3/3, {tap}, UDP QUIC {quic}")
    report["cross_organization_denied"] = True
    if routed:
        report["routing_evidence"] = "different subnets, gateway ARP, router MAC and decremented TTL in both TAP captures"
    (root / "validation.json").write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print("LAB_ONLY : deux noyaux Linux invités, TAP, ARP et ping bidirectionnel vérifiés")


if __name__ == "__main__":
    main()
