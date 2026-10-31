# Preuves locales — phase 3, 31 octobre 2026

Toutes les commandes ci-dessous ont été exécutées dans le dépôt local ou dans le laboratoire Linux isolé. Les captures permanentes sont dans [le dossier de deux VM](../lab/evidence/phase3-qemu-two-vms/README.md). Aucun accès HOME.BZH, SoftEther ou VLAN physique n'a été utilisé.

## Connectivité Ethernet réelle

Deux VM Alpine `3.24.3` sous QEMU/KVM `10.2.1` ont été démarrées indépendamment. Le serveur et leurs NIC de contrôle se trouvaient dans le namespace `kvpvmhost` sans interface physique et sans route par défaut. Les TAP internes aux invités étaient `kvplaba` `192.0.2.1/24` et `kvplabb` `192.0.2.2/24`. Le serveur écoutait `198.18.0.1:44555` et ne permettait que les IP de contrôle `.2` et `.6`, avec mTLS et politique Ed25519 signée.

| Commande/observation | Résultat |
|---|---|
| VM A `ping -n -c 3 -W 2 -I kvplaba 192.0.2.2` | **3 transmis, 3 reçus, 0 % de perte** ; voisin ARP `02:00:00:00:00:02`. [Sortie brute](../lab/evidence/phase3-qemu-two-vms/ping-a.txt). |
| VM B `ping -n -c 3 -W 2 -I kvplabb 192.0.2.1` | **3 transmis, 3 reçus, 0 % de perte** ; voisin ARP `02:00:00:00:00:01`. [Sortie brute](../lab/evidence/phase3-qemu-two-vms/ping-b.txt). |
| Captures invités `tap-a.pcap`, `tap-b.pcap` | Pour chaque TAP, 2 requêtes et 2 réponses ARP, 6 observations ICMP Echo Request et 6 Echo Reply. Le comptage inclut les directions vues par AF_PACKET ; il ne représente pas six pings différents. |
| Captures contrôle `quic-a.pcap`, `quic-b.pcap` | 26 datagrammes UDP sur le port Kermaria dans chaque capture. Le réseau de contrôle peut aussi contenir son propre ARP, distinct de celui des TAP. |
| Certificat A demandant `org-other/l2` | Rejet (`exit=1`), aucune interface `kvplabdeny` créée. [Trace brute](../lab/evidence/phase3-qemu-two-vms/denied-vm.txt). |
| `python lab/linux/analyser-preuves-vm.py lab/evidence/phase3-qemu-two-vms` | Code de sortie 0 ; [validation.json](../lab/evidence/phase3-qemu-two-vms/validation.json) enregistre les comptes et le refus. |

Les deux noyaux invités, leurs interfaces et la topologie hôte sont enregistrés avec les PCAP. Le [guide de reproduction](../lab/linux/LABO_DEUX_VM.md) donne les commandes de construction, d'isolation, d'exécution et d'arrêt. Un test dans trois namespaces WSL, distinct de la preuve à deux VM, se trouve également dans [summary.json](../lab/evidence/phase3-wsl-namespaces-2026-10-31/summary.json).

La campagne QEMU a utilisé des binaires statiques Linux compilés avec Rust 1.88 avant l'ajout du keepalive. Celui-ci n'a changé ni le format des trames ni la décision de commutation ; la suite de non-régression et un échange après 35 secondes d'inactivité ont été exécutés ensuite. Le [nouvel essai TAP/QUIC des sources finales en namespaces WSL](../lab/evidence/phase3-final-code-namespaces-2026-10-31/summary.json) réussit lui aussi et ses PCAP sont conservés, mais ce second essai ne démarre qu'un seul noyau. La campagne ne mesure pas le débit, les pertes induites ou le MTU de chemin.

## Validation du workspace final

| Environnement/commande | Résultat réel |
|---|---|
| Windows x64, Rust `1.88.0` GNU/llvm-mingw : `cargo +1.88.0 clippy --workspace --all-targets --locked -- -D warnings` | Réussi, zéro avertissement. |
| Même chaîne : `cargo +1.88.0 test --workspace --locked` et `cargo +1.88.0 build --workspace --locked` | **45 tests réussis**, zéro échec ; build réussi. Le test du serveur vérifie 35 secondes sans trafic applicatif, puis un nouvel échange. |
| Ubuntu 26.04 WSL, Rust natif `1.93.1`/GCC : `cargo test --workspace --offline --locked` et `cargo build --workspace --offline --locked` | **45 tests réussis**, zéro échec ; build réussi. Le test de statut suit une session réelle puis sa fermeture sur Linux. |
| .NET SDK 10 : build API Release et programme `Kermaria.ControlApi.IntegrationTests` | Réussis ; HTTP 401/403, organisation, réponse moteur invalide/refusée, idempotence/audit. |
| `lab/tester-admin-moteur.ps1 -FixtureDir <dossier-temporaire>` | Réussi sur loopback avec les vrais processus `kvp-server-lab`, `kvp-probe-lab` et l'API : état disponible, une session connectée, puis zéro après fermeture. [Sortie conservée](../lab/evidence/phase3-admin-status.txt). Les jetons étaient éphémères en mémoire. |
| Node 24 : `npm test` et `npm run build` sous `server/web` | **4 tests frontend réussis** ; TypeScript et Vite compilés. |
| `windows/driver/tests/test_queue.ps1 -Compiler clang` | Réussi pour la file C utilisateur. `windows/driver/build-lab.ps1` refuse explicitement l'absence de MSVC/WDK. Aucun SYS n'a été produit. |
| `python lab/linux/analyser-preuves.py` sur les PCAP namespaces et `analyser-preuves-vm.py` sur les PCAP VM | Réussis ; les fichiers PCAP et sorties ping sont conservés. |

La CI distante est **NON EXÉCUTÉE** : aucun remote Git n'est configuré. Les plateformes Linux et Windows couvertes par les commandes locales ci-dessus ne prouvent pas Windows Server 2025, NDIS ou la production.

## Environnement et nettoyage

Pour réaliser la preuve, QEMU/KVM et une chaîne Rust/GCC de laboratoire ont été installés **dans l'unique distribution WSL Ubuntu**, via les paquets officiels Ubuntu ; l'ISO Alpine a été téléchargée et vérifiée par SHA-256. Un proxy HTTP temporaire lié à l'interface virtuelle WSL et limité aux dépôts Ubuntu officiels a été arrêté après installation. Les VM, le serveur, le transfert local et le namespace `kvpvmhost` ont été arrêtés ; une inspection ultérieure n'a trouvé ni namespace ni QEMU restant. Aucun outil WDK n'a été installé.

Des clés privées **générées uniquement pour le laboratoire** subsistent hors dépôt dans les dossiers temporaires de la campagne QEMU. Deux tentatives de nettoyage par chemin exact ont été rejetées par la revue automatique avec le motif `blocked by policy`, y compris la variante ciblant uniquement les fichiers de clés. Aucune clé privée n'a été copiée dans les preuves ou ajoutée à Git ; la suppression manuelle de ces dossiers temporaires reste nécessaire.
