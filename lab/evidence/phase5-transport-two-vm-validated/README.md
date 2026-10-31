# Campagne transport deux VM — LAB_ONLY

Deux VM Alpine virt 3.24.3 QEMU/KVM indépendantes, 768 Mio chacune, noyau invité et réseau consignés dans `vm-*-topology.txt`, exécutent un banc TAP point à point, mTLS, avec organisation/hub de laboratoire fixes. Le serveur Kermaria et sa politique v2 ne sont pas employés par ce banc. Le namespace hôte contient uniquement `lo`, deux TAP et deux routes `198.18.0.0/30` ; le routage entre ces TAP est activé dans ce namespace, sans route par défaut ni interface physique. Les adresses 192.0.2.0/24 sont utilisées seulement à travers les TAP du banc. La preuve de nettoyage est `cleanup.txt`.

Le fichier `build.json` donne les empreintes de l'ISO, du binaire statique, du générateur de charge, du verrouillage et des sources. `harness-measured.py` conserve exactement le lanceur utilisé : son SHA-256 est `harness_sha256`. Le lanceur courant corrige depuis une difficulté de récupération des codes de sortie des processus de charge. Une sortie `server_exit=127` dans cette archive peut provenir du shell interactif qui a déjà récolté le travail ; lire les octets et la mention `Done(1)` conservés dans le journal du serveur. En cas d'échec TCP/MTU ci-dessous, le code client `charge_exit=1` et les octets reçus établissent l'échec.

Les profils appliquent `netem` aux deux liaisons de contrôle : 0 %, 1 %, 5 %, puis MTU des deux interfaces hôtes réduit de 1500 à 1280, après établissement de la session. Les comptes de paquets éliminés sont la différence avant/après, dans les `*-netem*.txt`. Les captures `*-underlay.pcap` ont été prises manuellement pendant la campagne et contiennent chacune 500 trames ; leur charge QUIC n'est pas déchiffrée. Elles ont ajouté une charge hôte pendant une partie du test.

Chaque essai comprend 20 pings, 2 Mio TCP et 500 datagrammes UDP applicatifs de 1 024 octets envoyés à intervalle de 2 ms. Les paquets UDP sont identiques, le nombre reçu ne garantit pas leur unicité. RTT p50/p95/p99 concernent les pings reçus uniquement ; avec 20 échantillons les centiles extrêmes sont peu représentatifs. Le débit TCP actif correspond aux octets reçus divisés par le délai entre première et dernière lecture : il ne mesure ni la capacité maximale, ni le temps de connexion. Le débit UDP actif ne comprend pas les trois secondes d'attente de fin. Les CPU A/B sont des moyennes du processus de banc pendant le profil entier, en pourcentage d'un cœur invité, à partir de `/proc/<pid>/stat`, `/proc/uptime` et de `CLK_TCK=100` ; RSS et maximum résident sont relevés dans `/proc/<pid>/status`. Ces moyennes incluent les périodes d'attente et ne sont pas des mesures de CPU machine.

| Mode | Profil | ICMP reçu | RTT p50/p95/p99 ms | TCP octets reçus | UDP reçus | CPU A/B % | RSS A/B Kio |
|---|---|---:|---|---:|---:|---|---|
| Streams | 0 % | 20/20 | 1,599 / 3,268 / 3,268 | 2 097 152 | 500/500 | 7,67 / 7,82 | 7 572 / 9 752 |
| Streams | 1 % | 20/20 | 1,745 / 32,208 / 32,208 | 2 097 152 | 500/500 | 7,48 / 7,75 | 7 640 / 9 756 |
| Streams | 5 % | 20/20 | 3,073 / 33,637 / 33,637 | 2 097 152 | 500/500 | 7,71 / 8,12 | 7 640 / 9 756 |
| Streams | MTU 1280 | 20/20 | 1,621 / 2,791 / 2,791 | 2 097 152 | 500/500 | 8,10 / 8,23 | 7 648 / 9 820 |
| DATAGRAM | 0 % | 20/20 | 4,621 / 10,419 / 10,419 | 2 097 152 | 500/500 | 14,03 / 12,66 | 7 676 / 9 580 |
| DATAGRAM | 1 % | 20/20 | 4,380 / 7,910 / 7,910 | 2 097 152 | 493/500 | 13,12 / 11,78 | 7 740 / 9 584 |
| DATAGRAM | 5 % | 20/20 | 3,296 / 7,335 / 7,335 | 2 097 152 | 487/500 | 12,65 / 12,05 | 7 796 / 9 608 |
| DATAGRAM | MTU 1280 | 20/20 | 1,717 / 2,923 / 2,923 | **1 024** | 500/500 | 1,83 / 1,70 | 7 796 / 9 608 |

Le dernier profil est un **échec TCP** : le client a écrit 79 216 octets avant de dépasser son délai et le serveur n'en a reçu que 1 024 sur les 2 Mio attendus. Les débits, limites et compteurs complets figurent dans `summary-analyzed.json` et les fichiers bruts. Les valeurs CPU dans cette ligne couvrent les longues attentes dues à l'échec. La [répétition ciblée](../phase5-transport-mtu1280-retest/README.md) reproduit l'échec et montre des paquets UDP surdimensionnés avec DF et des ICMP MTU 1280. Le diagnostic précis dans Quinn/KVD1 reste ouvert.

Pour chaque mode, une perte temporaire de 100 % donne 0/3 pings ; après rétablissement, 3/3 ; après arrêt puis redémarrage explicite des deux processus, 3/3. Ceci ne démontre aucune reconnexion automatique. Il s'agit d'un seul passage par profil, dans un ordre fixe et sous un binaire debug : ces chiffres ne permettent pas de proclamer un mode supérieur. La saturation antérieure est documentée dans `phase4-transport-saturation/`.

## Reproduction

Sous WSL root avec KVM/TUN et les dépendances documentées dans `LABO_DEUX_VM.md` :

```sh
CARGO_HOME=/mnt/c/Users/zhounsah/.cargo CARGO_TARGET_DIR=/root/kvp-p5-transport-target cargo rustc --offline --locked -p kvp-tap-linux --bin kvp-transport-tap-lab -- -C target-feature=+crt-static
gcc -static -O2 -Wall -Wextra -Werror -o /root/kvp-p5-charge lab/linux/charge-transport-vm.c
TMPDIR=/var/tmp python3 lab/linux/mesurer-transport-deux-vm.py --binary /root/kvp-p5-transport-target/debug/kvp-transport-tap-lab --charge /root/kvp-p5-charge --iso /chemin/vers/alpine-virt-3.24.3-x86_64.iso --evidence /chemin/nouveau
python3 lab/linux/analyser-transport-deux-vm.py /chemin/nouveau
```

L'ISO est vérifiée par empreinte ; la sortie doit être un répertoire vide. Les variables `KVP_BENCH_MODES`, `KVP_BENCH_PROFILES`, `KVP_BENCH_CAPTURE` permettent de limiter une répétition ; voir le second rapport. Les caches et chemins indiqués doivent être adaptés à l'hôte. Les certificats et clés créés pour ce labo sont éphémères et absents du dépôt.
