# Kermaria VPN — prototype de laboratoire

Ce dépôt contient le démarrage du moteur Kermaria VPN, destiné à devenir un produit autonome, auto-hébergé et multi-organisations. Les composants livrés opèrent **uniquement en mémoire ou sur la boucle locale** (`LAB_ONLY`). Ils ne créent aucune carte Windows, aucun bridge ou route système, et n'installent aucun service. Ils ne se connectent à aucune infrastructure d'entreprise.

## État des composants

| Composant | Fonction disponible | Limite principale |
|---|---|---|
| `kvp-protocol` | Contrats JSON/Rust v1 conservés et v2 avec organisation explicite ; validation de base. | Pas de signature ni de distribution de politique. |
| `kvp-core` | Refus par défaut et contrôles de périmètre organisation/port/hub. | Contrôles non raccordés à un orchestrateur ou audit persistant. |
| `kvp-switch` | Hubs Ethernet L2 isolés par organisation en mémoire, ports access/trunk, FDB bornée, ACL et garde-fous. | Pas de bridge physique, de pilote ni de garantie contre toutes les boucles. |
| `kvp-transport-quic` | Sessions QUIC/TLS 1.3 mutuelles sur boucle locale, association certificat/organisation/hub côté serveur. | Flux fiable de laboratoire ; pas de gestion de certificats, de révocation ou de service public. |
| `kvp-server` | Service de laboratoire multiprocessus : politique signée, affectation serveur des ports/MAC, ACL, quotas, logs et déconnexion. | Trames échangées sur loopback ; aucune carte OS ni preuve d'ARP/ping entre VM. |
| `kvp-router` | Routeur IPv4 en mémoire, interfaces de hubs, routes et ACL, TTL/checksum et MTU. | Pas de résolution ARP, d'IPv6 opérationnel ni de liaison continue au serveur. |
| `kvp-lab` | CLI interactive pour ports virtuels, table MAC et distribution de trames ARP/IPv4 simulées. | Pas de pile IP ni de ping réseau réel. |
| API/Web `server/` | API locale authentifiée et auditée, console React français/anglais. | Hubs simulés ; API non reliée au moteur, état VPN indisponible. |
| `windows/driver` | Squelette NDIS et modèle de file mémoire testé en espace utilisateur. | NDIS non compilé/chargé ; aucune carte virtuelle créée. |

Le détail des preuves et du travail restant figure dans [l'état d'implémentation](docs/ETAT_IMPLEMENTATION.md) et les [preuves de phase 2](docs/PREUVES_PHASE2.md). La [stratégie produit](docs/PRODUCT_STRATEGY.md) décrit la cible internationale et le [rapport pilote Windows](docs/D01-PILOTE-LAB.md) distingue les exigences des essais réellement effectués.

## Compiler et tester

Prévoir Rust avec `cargo`, `rustfmt` et `clippy`, ainsi qu'une chaîne native adaptée à la cible. Sur Windows, la voie recommandée pour un build reproductible est Rust cible MSVC avec les outils C++ Microsoft. La [procédure Windows](docs/BUILD_WINDOWS.md) précise les prérequis. La CI est configurée pour Windows/Linux et Rust 1.88/stable ; aucun run distant n'est encore disponible. Les dépendances sont figées dans `Cargo.lock`.

```powershell
./scripts/test.ps1
cargo build --workspace --locked
cargo run -p kvp-lab --locked
```

Sous Linux : `sh scripts/test.sh`. La CLI affiche `LAB_ONLY`. Dans la CLI, taper `scenario` pour une démonstration autonome, ou créer un hub avec `hub create organisation-demo hub-demo`, puis `port add 1 10`, `port add 2 10`, `allow 1 2`, `send 1 02:00:00:00:00:01 ff:ff:ff:ff:ff:ff`, `show fdb` et `show stats`. La sélection d'une organisation dans cette CLI n'authentifie aucun utilisateur.

Le transport dispose d'un binaire `kvp-quic-lab` et de tests qui utilisent des certificats de test éphémères et `127.0.0.1`. Son contrat et ses limites sont décrits dans [la documentation de la crate](crates/kvp-transport-quic/README.md). Aucun certificat de production ne doit être utilisé.

Le [service réseau de laboratoire](crates/kvp-server/README.md) explique la politique signée et le test à trois processus. Le [routeur IPv4](crates/kvp-router/README.md) et [l'API de laboratoire](server/control-api/README.md) disposent chacun de commandes et de limites propres. Leurs essais n'ouvrent aucun chemin vers un réseau réel.

## Architecture cible

Le commutateur L2 est indépendant de Windows : ses ports virtuels reçoivent des trames en mémoire. Le service de laboratoire relie déjà deux clients QUIC authentifiés à ce moteur sur loopback. La prochaine intégration réseau exige un pilote Ethernet virtuel Windows construit, signé et testé dans des VM isolées. Le routeur L3 en mémoire doit encore être relié en continu à un port du service. L'API/Web utilise un backend fictif séparé ; la HA avec fencing reste à développer.

Les contraintes et critères de développement sont dans [le backlog](backlog/LOTS_CODEX.md), [l'architecture](docs/ARCHITECTURE.md) et [la sécurité](docs/SECURITE.md). Toute expérience sur interface physique ou VLAN réel nécessite un chantier séparé et une autorisation explicite.
