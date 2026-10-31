# DATAGRAM, chemin connu à MTU 1280 et perte 5 % — LAB_ONLY

Session et deux VM neuves, namespace isolé, liens à 1280 avant connexion, `KVP_LAB_PATH_MTU=1280` des deux côtés ; Quinn utilise 1232 octets de charge UDP et sa découverte PMTU est désactivée explicitement. Netem perte 5 % sur les deux liens avec seed 42. Sans garantie si le chemin réel descend sous la borne déclarée. Banc point à point, hors service Kermaria et hors HOME.BZH.

ICMP 18/20, RTT p50/p95/p99 1.624/3.503/3.503 ms parmi les réponses ; TCP 2097152/2 097 152 octets reçus, débit actif 6.0127 Mbit/s ; UDP 480/500 reçus (unicité non vérifiée). CPU A/B 8.57/8.03 % d'un cœur, RSS 7572/7500 Kio. Sorties client/serveur et compteurs bruts conservés. Série unique, 20 RTT, capture bornée, résultats non représentatifs statistiquement. Les unités agrégées visibles sur les TAP peuvent refléter des offloads, pas nécessairement la taille réelle sur le fil.

Le binaire correspond au commit `877b1e4` ; `build.json`, `source-hashes.json`, `harness-measured.py` et PCAP documentent le passage. `cleanup.txt` confirme l'arrêt des VM et la suppression du namespace ; aucune clé éphémère n'est archivée. Reproduction : voir la preuve sans perte ; utiliser `KVP_BENCH_INITIAL_MTU=1280 KVP_BENCH_PATH_MTU=1280 KVP_BENCH_PROFILES=mtu1280-loss5 KVP_BENCH_MODES=datagram KVP_BENCH_CAPTURE=1`.
