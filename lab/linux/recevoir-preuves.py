#!/usr/bin/env python3
"""LAB_ONLY : reçoit une archive de preuve depuis une IP de VM autorisée."""

import socket
import sys
from pathlib import Path


def main() -> None:
    if len(sys.argv) != 4:
        raise SystemExit("Usage : recevoir-preuves.py PORT IP_VM FICHIER_SORTIE")
    port, allowed_ip, destination = int(sys.argv[1]), sys.argv[2], Path(sys.argv[3])
    if port not in (9001, 9002) or allowed_ip not in ("198.18.0.2", "198.18.0.6"):
        raise SystemExit("pair de laboratoire invalide")
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.settimeout(20)
        listener.bind(("198.18.0.1", port))
        listener.listen(1)
        connection, peer = listener.accept()
        if peer[0] != allowed_ip:
            connection.close()
            raise SystemExit("origine refusée")
        connection.settimeout(5)
        with connection, destination.open("wb") as output:
            total = 0
            while data := connection.recv(65536):
                total += len(data)
                if total > 1_048_576:
                    raise SystemExit("preuve trop volumineuse")
                output.write(data)
    print(f"LAB_ONLY : {total} octets reçus depuis {allowed_ip}")


if __name__ == "__main__":
    main()
