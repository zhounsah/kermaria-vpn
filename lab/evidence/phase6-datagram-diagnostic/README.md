# Diagnostic DATAGRAM et MTU réduit — LAB_ONLY

Deux VM QEMU Alpine et le namespace isolé du banc phase 5 ; session établie à MTU 1500 puis liens de contrôle abaissés à 1280, sans perte `netem`. TCP n'a reçu que 1 024 octets sur 2 Mio. `cleanup.txt` atteste l'arrêt des VM et la suppression du namespace. Les adresses sont celles de laboratoire, aucun réseau HOME.BZH.

Les instantanés `datagram-bench-b.log` montrent `udp_payload_mtu=1452`, `max_datagram=1414`, des pertes augmentant jusqu'à 29 alors que `black_holes=0`, puis `black_holes=1`, `udp_payload_mtu=1200` et `max_datagram=1162` après le délai TCP. L'échantillonnage est de deux secondes, sans horodatage absolu ; il indique l'ordre, pas une chronologie exacte. Le compteur de fragments transmis compte l'acceptation par Quinn, pas leur émission ou réception garantie.

Le script `lab/linux/analyser-pcap-pmtu.py` relève sur B 18 UDP IPv4 de plus de 1280 avec DF, 18 ICMP fragmentation nécessaire annonçant 1280 ; sur A aucun UDP surdimensionné. Les captures ne déchiffrent pas QUIC et ne relient pas chaque fragment à un paquet précis ; les observations associent une estimation périmée à l'échec, sans exclure d'autres facteurs ni prouver un comportement général. L'instrumentation initiale a été affinée après cette capture ; `build.json` conserve l'empreinte du binaire mais pas celle de toutes ses sources, ce qui limite la reproductibilité exacte de ce premier diagnostic.

Lancement avec `KVP_BENCH_MODES=datagram KVP_BENCH_PROFILES=mtu1280 KVP_BENCH_CAPTURE=1` et les autres arguments du [banc phase 5](../phase5-transport-two-vm-validated/README.md). Les certificats sont éphémères et non archivés.
