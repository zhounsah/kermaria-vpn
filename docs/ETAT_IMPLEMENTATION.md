# État d'implémentation — phase 4, 31 octobre 2026

## Synthèse vérifiée de la phase 4

Le moteur **Linux LAB_ONLY** a été réévalué après intégration de la politique Ed25519 v2. Deux VM QEMU Alpine indépendantes ont de nouveau échangé ARP et ICMP IPv4 sur leurs TAP : **3/3 pings dans chaque sens**, PCAP des deux TAP et des deux liaisons QUIC, certificat d'une organisation étrangère refusé. Voir [la campagne complète](../lab/evidence/phase4-qemu-final-full/README.md) et son [résultat analysé](../lab/evidence/phase4-qemu-final-full/validation.json). Les binaires Linux utilisés ont été compilés en `static-pie` depuis le commit moteur `3b632998` ; le serveur utilise toujours les QUIC **Streams**. Les chemins de contrôle directs A↔B ont été refusés ; le namespace et les deux QEMU ont été arrêtés après l'essai. Ce résultat n'établit aucune compatibilité Windows ou production.

| Chantier | Compilé / testé | Prototype / non développé |
|---|---|---|
| Politique v2 | Serveur Linux compilé et tests multiprocessus : signature Ed25519, liaison certificat/organisation/hub/port/VLAN/MAC/ACL, expiration, révision monotone, révocation en cours de session, refus du rejeu et du journal corrompu après redémarrage. Journal local verrouillé et synchronisé sous Unix. Isolation inter-organisations maintenue. | Stockage Windows, rotation des clés, horloge sûre, protection contre suppression ou restauration du journal par un administrateur privilégié et qualification WAN non développés. |
| L2 et L3 | L2 natif sur deux VM, preuve ARP/ICMP/QUIC archivée. Routeur IPv4 en mémoire et voisinage partiel toujours testés isolément. | L3 continu dans le service et bridge physique non développés ; aucun VLAN de production touché. |
| Transport | `KVD1` DATAGRAM versionné **distinct**, tests mTLS loopback, fragmentation/réassemblage bornés, tests de doublons, collisions, expiration. Bancs reproductibles loopback/netem 0/1/5 % de pertes, réordonnancement configuré, MTU loopback 1280, rafale de 10 000 trames et reconnexion explicite ; [preuves](../lab/evidence/phase4-transport-netem/README.md). | DATAGRAM non branché au serveur/TAP ; aucune comparaison inter-VM, preuve de PMTU, réordonnancement effectif ou reconnexion automatique. Les mesures locales ne justifient aucun choix de transport. |
| Pilote Windows | Modèles C utilisateur et contrat IPC versionné testés sous Clang Windows ; file expérimentale NDIS testée avec faux en-têtes sous WSL GCC/ASan/UBSan. [Résultats](../windows/driver/tests/RESULTATS.md). | **Aucun pilote compilé par le WDK** : MSVC/WDK absents. Miniport toujours non initialisable ; callbacks TX/RX/OID, IPC noyau, INF/CAT/SYS, signature et deux adaptateurs Windows non réalisés. Aucune installation en VM ou RDC-07. |
| Administration | API .NET et Web compilés/testés ; lectures authentifiées des hubs, ports, sessions et comptes issus d'un instantané moteur filtré par organisation, vérifié avant affichage. [Essai avec le vrai serveur Linux](../lab/evidence/phase4-admin-engine/README.md) : une session et un port connectés, puis zéro après fermeture. Rôles locaux deny par défaut, audit/idempotence de la création **simulée**, interface français/anglais testée. | Les comptes ne mesurent pas les octets/trames. Aucune commande de mutation du moteur, source de vérité de configuration commune ou RBAC produit complet. La création de hub reste explicitement simulée. |

**Vérifications intégrées.** Après les commits sécurité et transport, `cargo test --workspace --offline --locked` sous WSL Rust 1.93.1 a réussi : **52 tests réussis**, 2 bancs ignorés par défaut, zéro échec. `cargo +1.88.0 fmt --all -- --check` a réussi sous Windows. Les tests d'intégration .NET, `npm test` (4/4) et `npm run build`, ainsi que les tests C sous Windows Clang ont réussi. Les bancs ignorés ont été exécutés explicitement par le chantier transport ; voir leurs archives. Clippy Linux n'est pas installé dans la distribution utilisée ; la chaîne Windows GNU locale ne lie pas les proc-macros avec son jeu de bibliothèques actuel. Aucun résultat Clippy intégré n'est donc revendiqué. Le script WDK refuse explicitement le build sans MSVC/WDK.

**Travail encore requis pour l'objectif produit.** Compiler et qualifier un miniport réellement fonctionnel dans une chaîne WDK vérifiée, puis demander l'autorisation explicite et le plan de retour arrière avant toute installation sur deux VM Windows isolées. Brancher une interface de commande administrative moteur avec source de vérité, contrôles d'organisation/RBAC, audit et reprise transactionnelle. Compléter le L3 dans le service, la PKI et les protections du stockage de politique ; qualifier DATAGRAM seulement après mesures comparables. L'installation auto-hébergée, la distribution commerciale, HA et Windows Server 2025 restent non prouvées.

## Historique : état de la phase 3 au 31 octobre 2026

**Résultat principal : un VPN Ethernet L2 fonctionnel a été démontré entre deux VM Linux distinctes dans un laboratoire strictement isolé.** Les piles réseau des invités ont créé leurs interfaces TAP, résolu ARP et échangé des pings IPv4 dans les deux sens au travers du transport QUIC/TLS et du switch Kermaria. Ce résultat **ne démontre aucune compatibilité du pilote Windows** et n'autorise aucun déploiement HOME.BZH.

## Preuve inter-systèmes

Deux processus QEMU/KVM indépendants ont démarré Alpine Linux `3.24.3` avec chacun son noyau `6.18.58-0-virt`, sa NIC de contrôle et son interface TAP Kermaria. Le serveur tournait dans un namespace WSL `kvpvmhost` ne possédant que deux TAP de contrôle privés, `lo`, deux routes locales et **aucune route par défaut ni interface physique**. Les VM n'avaient pas de chemin direct entre leurs adresses de contrôle. Les fonctions de transport non-loopback exigent explicitement `198.18.0.0/15` et une liste de pairs IP ; les anciennes fonctions restent limitées à loopback.

La politique Ed25519 signée affectait certificats, organisation `org-lab`, hub `l2`, ports, VLAN virtuel et MAC autorisées. Le client A dans la VM A portait `kvplaba`/`192.0.2.1`, le client B `kvplabb`/`192.0.2.2`. Aucun bridge physique, route HOME.BZH ou VLAN de production n'a été créé.

| Critère | Observation enregistrée |
|---|---|
| Interfaces TAP visibles | [VM A](../lab/evidence/phase3-qemu-two-vms/interface-a.txt) et [VM B](../lab/evidence/phase3-qemu-two-vms/interface-b.txt) : TAP `UP` avec IP/MAC distinctes. |
| ARP réel | Tables [A](../lab/evidence/phase3-qemu-two-vms/neigh-a.txt) et [B](../lab/evidence/phase3-qemu-two-vms/neigh-b.txt) contiennent les MAC de l'autre VM ; les PCAP des TAP contiennent requêtes et réponses ARP. |
| Ping IPv4 A→B et B→A | [ping A](../lab/evidence/phase3-qemu-two-vms/ping-a.txt) et [ping B](../lab/evidence/phase3-qemu-two-vms/ping-b.txt) : **3 émis, 3 reçus, 0 % de perte** chacun. |
| Trames via QUIC | [PCAP TAP A/B et contrôle QUIC A/B](../lab/evidence/phase3-qemu-two-vms/README.md) : ARP/ICMP sur les TAP, 26 datagrammes UDP de contrôle observés sur chaque liaison. L'[analyseur](../lab/linux/analyser-preuves-vm.py) confirme ces propriétés. |
| Refus d'une autre organisation | [denied-vm.txt](../lab/evidence/phase3-qemu-two-vms/denied-vm.txt) : le certificat A demandé pour `org-other/l2` est refusé ; aucun TAP `kvplabdeny` n'est créé. |
| Isolation et arrêt | [Topologie hôte](../lab/evidence/phase3-qemu-two-vms/host-topology.txt) et [deux QEMU](../lab/evidence/phase3-qemu-two-vms/vm-processes.txt) enregistrés ; VM arrêtées, serveur arrêté, namespace et processus QEMU absents au contrôle final. |

La [fiche de preuve complète](../lab/evidence/phase3-qemu-two-vms/README.md) inclut versions, empreintes, limites et liens vers les captures. Après les dernières modifications du code, un [nouvel essai à trois namespaces WSL](../lab/evidence/phase3-final-code-namespaces-2026-10-31/summary.json) a aussi réussi avec les binaires Linux natifs ; il vérifie la non-régression OS, sans se substituer aux deux VM. Les PCAP ne sont pas une mesure de performance : la campagne n'a pas injecté de pertes ni exploré le MTU de chemin.

## Validation de code exécutée

| Vérification | État |
|---|---|
| Rust 1.88.0 sur Windows GNU : `cargo +1.88.0 test --workspace --locked`, Clippy `--all-targets -D warnings`, build | **45 tests réussis**, zéro échec ; Clippy sans avertissement ; build réussi après la dernière refactorisation. Voir [PREUVES_PHASE3.md](PREUVES_PHASE3.md). |
| Rust natif Linux 1.93.1 sous WSL : `cargo test --workspace --offline --locked` et build | **45 tests réussis**, zéro échec ; build réussi après la dernière refactorisation. Le test de statut/déconnexion passe sur les deux OS. |
| Compilation Linux des binaires `kvp-server-lab` et `kvp-tap-linux` | Réalisée pour la campagne QEMU avec Rust 1.88/cible statique musl depuis une copie temporaire du workspace. Les binaires ont été **exécutés dans les VM**. Un build natif Linux 1.93 est également disponible pour tests locaux. |
| `dotnet build` et projet d'intégration API | Réussis. Tests avec faux moteur et [script moteur réel→API](../lab/tester-admin-moteur.ps1) : moteur disponible, session réellement observée puis déconnectée. |
| `npm test`, `npm run build` | Réussis : quatre tests frontend, TypeScript et Vite. |
| `windows/driver/tests/test_queue.ps1` | Réussi pour la seule file C en espace utilisateur. Le [script WDK](../windows/driver/build-lab.ps1) échoue explicitement sans MSVC/WDK. |
| CI distante | **NON EXÉCUTÉE** : le dépôt local n'a toujours pas de remote Git configuré. |

## État des composants

| Lot | Statut réel et limite |
|---|---|
| A/B/C et service de laboratoire | **Compilés, testés, et preuve L2 réelle sur deux VM Linux.** mTLS, politique v1 signée, binding serveur organisation/hub/port/MAC, ACL fermées par défaut, quotas et journalisation structurée. Keepalive QUIC ajouté après la campagne inter-VM et testé sur 35 secondes d'inactivité. Le flux de données reste QUIC fiable ordonné, sans DATAGRAM ni reconnexion automatique. |
| `kvp-tap-linux` | **Compilé et exécuté dans les deux VM.** TAP éphémère après admission ; aucune configuration IP/route automatique, aucun bridge. Scripts et analyseurs de laboratoire dans `lab/linux/`. |
| Routeur L3 | **IPv4 en mémoire testé ; voisinage partiel.** Cache de voisins borné/expirant et isolé par interface, mais pas de génération/validation de trames ARP, ni ICMP d'erreur, ni intégration continue au serveur. L'ARP prouvé par les VM appartient au **plan L2 des OS invités**, pas au routeur Kermaria. |
| Politique v2 de sécurité | **Prototype compilé/testé séparément.** Vérifie signature, version, temps, révision, liste de révocation et bornes de quotas avec stockage anti-rejeu volatile. Elle ne contient pas encore tous les champs de la politique serveur v1 et **n'est pas intégrée au serveur**. L'admission réelle de la campagne utilise la politique v1 sans expiration ni anti-rejeu durable. Voir [ADR-007](ADR-007-SECURITE-TRANSPORT.md). |
| Administration | **API et Web compilés/testés en LAB_ONLY.** Un endpoint moteur HTTP loopback, authentifié par jeton dédié et limité à une organisation, expose hubs, ports et sessions réellement présents en mémoire. L'API vérifie version, organisation, références et taille, signale `unavailable` en cas d'échec et distingue ces observations des hubs fictifs. Le script moteur→API vérifie une session connectée puis absente après fermeture. RBAC produit, TLS/PKI/MFA et audit infalsifiable restent absents. |
| Windows D01/D02 | **Squelette non compilé.** Pas de MSVC/WDK détecté dans les emplacements inspectés, aucun INF/CAT/SYS installable, aucune carte Windows créée. La file C indépendante passe ses tests. Voir [D02-WINDOWS-LAB.md](D02-WINDOWS-LAB.md). Aucun pilote installé sur RDC-07 ni VM. |
| HA, bridges VLAN physiques, IKEv2, client WinUI, Always On, Tailscale | **Non développés ou non prouvés.** Le succès Linux n'établit aucune de ces fonctionnalités. |

## Risques et prochain travail

1. **Windows** : obtenir une chaîne Visual Studio/WDK vérifiée, développer un vrai miniport NDIS TX/RX et un paquet signé, puis présenter le plan de retour arrière et la VM précise avant toute demande d'autorisation d'installation. Aucun contournement Secure Boot/HVCI.
2. **Sécurité produit** : faire converger la politique v2 et les bindings v1, ajouter un magasin de révision durable et atomique, intégrer expiration/révocation à chaque admission et aux sessions en cours, protéger la PKI et limiter les négociations simultanées. Le LAB_ONLY n'est pas prêt pour le WAN.
3. **Routeur** : valider les réponses ARP sollicitées, générer ICMP d'erreur si MTU/TTL, résoudre le prochain saut, brancher un port routeur au service et tester les chemins aller/retour. Préparer IPv6 séparément.
4. **Transport** : mesurer perte 0/1/5 %, PMTU, latence p50/p95/p99 et débit entre VM ; comparer flux fiable/DATAGRAM selon [ADR-006](ADR-006-QUIC-FLUX-DATAGRAMMES.md), sans changer le protocole avant preuve.
5. **Administration et commercialisation** : renforcer authentification interne, contrôles d'organisation par principal, RBAC, audit durable et séparation Web/moteur, puis CI distante sur un remote autorisé. L'installation autonome, les licences et Windows Server 2025 restent à qualifier.

Les dossiers temporaires de la campagne QEMU contiennent encore des **clés privées de test** hors dépôt : l'effacement demandé par l'agent a été refusé par la revue automatique (`blocked by policy`), y compris sous une forme ciblée. Leur suppression manuelle est nécessaire ; aucune clé n'a été ajoutée au dépôt.
