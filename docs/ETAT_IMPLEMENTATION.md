# État d'implémentation — phase 2, 31 octobre 2026

**Kermaria VPN reste un laboratoire `LAB_ONLY`.** Aucun système HOME.BZH, SoftEther, VLAN, hyperviseur ou service de production n'a été modifié. La connectivité Ethernet entre deux VM avec résolution ARP par leur système d'exploitation et ping IPv4 **n'est pas démontrée**.

## Résultats exécutés dans le dépôt assemblé

| Vérification locale | Résultat observé |
|---|---|
| Rust `1.88.0` GNU/Windows, `cargo +1.88.0 test --workspace --locked` | **38 tests réussis**, zéro échec. La compatibilité avec le minimum déclaré est donc vérifiée sur cette cible. |
| Rust `1.88.0`, `cargo +1.88.0 build --workspace --locked` | Réussi. |
| Rust `1.99.1`, `scripts/test.ps1` (fmt, Clippy toutes cibles, tests) et `cargo build --workspace --locked` | Réussis ; Clippy avec `-D warnings`. |
| ASP.NET Core 10, `dotnet build` de l'API | Réussi, zéro avertissement et zéro erreur. |
| `dotnet run` du projet d'intégration HTTP | Réussi : authentification, rôles, organisation imposée côté serveur, idempotence persistante, audit et refus de journal corrompu. Ce programme est une suite d'assertions, pas un framework de tests avec décompte de cas. |
| Node 24, `npm ci`, `npm test`, `npm run build` | Réussis : **3 tests frontend**, TypeScript et Vite. |
| `windows/driver/tests/test_queue.ps1 -Compiler clang` | Réussi : modèle de file TX/RX mémoire en espace utilisateur. |
| OpenAPI `contracts/openapi/lab-v1.yaml` | YAML parsé localement, version 3.1.0, **7 opérations** pour les routes API. Validation de conformité automatique requête/réponse non exécutée. |
| Console Web dans navigateur sur loopback | Navigation, état moteur indisponible et marquage `LAB_ONLY` vérifiés visuellement ; le chantier administration a aussi vérifié connexion, création d'un hub fictif, audit, anglais et petit écran. |
| CI distante | **Non exécutée** : le dépôt Git local n'a pas de remote configuré. La CI est préparée pour Rust 1.88/stable sous Linux et Windows, et pour API/Web. |
| WDK/miniport Windows, deux NIC, tunnel inter-VM, ARP/ping OS | **NON EXÉCUTÉ**. Aucun pilote compilé, signé, installé ou chargé. |

Les commandes, versions et limites des preuves figurent dans [PREUVES_PHASE2.md](PREUVES_PHASE2.md). La chaîne GNU locale est détaillée dans [BUILD_WINDOWS.md](BUILD_WINDOWS.md) ; elle ne valide pas Windows Server 2025 ni le WDK.

## État par composant

| Composant | Statut | Fonctions effectivement disponibles et limites |
|---|---|---|
| Contrats `kvp-protocol` v1/v2, `kvp-core` | **Compilés et testés** | Contrats v2 avec `organization_id`, validation et contrôle de périmètre de base. Pas de système d'identité, d'API produit ou de politique distribuée. |
| Commutateur `kvp-switch` | **Compilé et testé en mémoire** | Ethernet II/802.1Q, hubs par organisation, FDB et vieillissement, ACL fermées par défaut, limites et purge ciblée de la FDB d'un port à la déconnexion. Gardes DHCP/RA expérimentales ; pas de preuve de sûreté d'un bridge physique ou de boucle distribuée. |
| Transport `kvp-transport-quic` | **Compilé et testé sur loopback** | QUIC/TLS 1.3 mTLS, nom serveur vérifié, version de laboratoire et association certificat/organisation/hub. Flux fiable ordonné ; pas de DATAGRAM, fragmentation, révocation ni tests de perte. Voir [ADR-006](ADR-006-QUIC-FLUX-DATAGRAMMES.md). |
| Service `kvp-server` | **Compilé et testé en laboratoire multiprocessus** | Une politique Ed25519 vérifiée affecte côté serveur certificat/organisation/hub/port/VLAN/MAC. Admission après réservation du port, quotas de sessions et de file, ACL, logs JSON sans secrets ni contenu de trame, nettoyage FDB, déconnexion/reconnexion. Un serveur et deux clients échangent des trames Ethernet simulées dans trois processus sur `127.0.0.1`. Il n'existe pas de carte OS, service Windows installé ou tunnel vers une VM. Politique sans expiration/anti-rejeu et identité sans cycle PKI. |
| Routeur `kvp-router` | **Compilé et testé en mémoire** | IPv4, interfaces logiques liées à organisation/hub, routes au préfixe le plus long, ACL directionnelles, TTL/checksum, MTU et événements bornés. Le test avec `Fabric` prouve une décision L2/L3 isolée en mémoire. ARP, voisins, ICMP d'erreur, fragmentation et IPv6 opérationnel manquent ; le routeur n'est pas branché en continu au service. |
| Prototype pilote D01 | **File mémoire compilée/testée ; squelette NDIS non compilé** | Projet WDK et callbacks esquissés. `KvpInitialize` échoue toujours ; aucun adaptateur ne peut démarrer. La file C testée n'est pas raccordée au miniport. Voir [D01-PILOTE-LAB.md](D01-PILOTE-LAB.md) et [résultats de file](../windows/driver/tests/RESULTATS.md). |
| API d'administration | **Compilée et testée sur loopback, backend simulé** | Routes `/api/v1`, Bearer configuré sans valeur par défaut, `admin`/`auditor`, contrôle serveur, motif + UUID d'idempotence pour la création d'un hub fictif, journal JSONL persistant et audit. Une seule organisation configurée à la fois ; pas de liaison à `kvp-server`, de TLS/MFA, de RBAC complet ni de journal infalsifiable. |
| Console React | **Compilée et vérifiée localement** | Sections d'administration, français/anglais, états erreur/chargement, hubs fictifs et audit reliés à l'API ; « moteur indisponible » demeure explicite. Les autres sections signalent leur absence. Le [concept graphique](../server/web/design/admin-lab-concept.png) s'inspire des maquettes, sans leurs données d'infrastructure. |
| Pilote opérationnel, adaptateurs Windows, bridge réel, HA, IKEv2, client WinUI, Always On, Tailscale | **Non développés ou non prouvés** | Aucun de ces éléments ne doit être présenté comme fonctionnel. Les références SRV-24/25 restent des cibles de recette future distinctes du code produit. |

## Critère principal et blocage actuel

Les tests prouvent la **transmission chiffrée de trames entre processus** et leur distribution par le hub mémoire. Ils construisent des trames ARP/IPv4 de test ; ils ne prouvent ni résolution ARP par Windows ni ping entre deux VM. La preuve demandée nécessite un miniport Ethernet Windows qui démarre, deux instances visibles dans `Get-NetAdapter`, une interface sécurisée service↔pilote et deux VM de laboratoire isolées. Le WDK et MSVC n'ont pas été trouvés dans les emplacements inspectés ; le code NDIS n'est pas compilé. L'installation du pilote dans une VM exigerait en outre l'autorisation préalable explicite demandée par l'utilisateur et un plan de retour arrière concret. Aucune demande d'installation n'est faite à ce stade car aucun paquet installable n'existe.

## Travaux suivants

1. Construire et qualifier le miniport avec une chaîne WDK vérifiée ; implémenter NDIS TX/RX, IPC restreint, identité stable de deux instances, INF et signature de laboratoire autorisée. Préparer les deux VM isolées et un retour arrière vérifiable avant de solliciter l'autorisation d'installation.
2. Relier le serveur QUIC à un fournisseur de ports Ethernet Windows, puis capturer ARP et ping IPv4 **sur les deux OS**. Ajouter les tests négatifs de MAC, hub et organisation. Aucun bridge physique n'est requis pour cette preuve.
3. Brancher le port routeur au service après résolution ARP/voisinage, ACL et génération d'ICMP d'erreur ; tests IP aller/retour et IPv6 séparés. Le routeur mémoire seul n'assure pas la connectivité OS.
4. Relier l'API au moteur avec source de vérité versionnée, identité forte, RBAC complet, audit résistant aux altérations, politiques expirantes et protection anti-rejeu. Tant que ce contrat n'existe pas, la console reste simulée.
5. Comparer flux QUIC et DATAGRAM sur réseau de laboratoire à pertes contrôlées, mesurer MTU, fragmentation, débit et latence avant de stabiliser le protocole ; suivre [l'ADR-006](ADR-006-QUIC-FLUX-DATAGRAMMES.md).
6. Exécuter la CI sur un remote autorisé, puis qualification Windows Server 2025, HVCI, Secure Boot, HA/fencing, IKEv2, sécurité multi-organisations et revue commerciale/licences avant tout déploiement réel.
