# Kermaria VPN — prototype de laboratoire

Ce dépôt contient le démarrage du moteur Kermaria VPN, destiné à devenir un produit autonome, auto-hébergé et multi-organisations. **Un tunnel Ethernet L2 a été démontré entre deux VM Linux de laboratoire** : les interfaces TAP de leurs noyaux ont résolu ARP et répondu au ping IPv4 dans les deux sens via QUIC et le commutateur Kermaria. Le serveur et les VM étaient isolés de toute interface physique. Le code ne crée aucune carte Windows et n'installe aucun service de production.

## État des composants

| Composant | Fonction disponible | Limite principale |
|---|---|---|
| `kvp-protocol` | Contrats JSON/Rust v1 conservés et v2 avec organisation explicite ; validation de base. | Pas de signature ni de distribution de politique. |
| `kvp-core` | Refus par défaut et contrôles de périmètre organisation/port/hub. | Contrôles non raccordés à un orchestrateur ou audit persistant. |
| `kvp-switch` | Hubs Ethernet L2 isolés par organisation en mémoire, ports access/trunk, FDB bornée, ACL et garde-fous. | Pas de bridge physique, de pilote ni de garantie contre toutes les boucles. |
| `kvp-transport-quic` | Sessions QUIC/TLS 1.3 mutuelles sur loopback ou réseau d'essai isolé explicite ; association certificat/organisation/hub côté serveur. | Flux fiable ; pas de DATAGRAM, PKI produit ou révocation active. |
| `kvp-server` | Service de laboratoire : politique signée, affectation serveur des ports/MAC, ACL, quotas, logs, statut moteur authentifié. | Politique v1 sans expiration/anti-rejeu durable ; pas d'exposition WAN. |
| `kvp-tap-linux` | TAP éphémère dans chaque VM après admission ; trames OS transportées via QUIC. | Aucun bridge physique, pas de reconnexion automatique. |
| `kvp-router` | Routeur IPv4 en mémoire, interfaces de hubs, routes et ACL, TTL/checksum, MTU, cache de voisins borné. | ARP du routeur non implémenté ; l'ARP démontré provient du plan L2 des VM. |
| `kvp-policy` | Prototype v2 signé : expiration, révision, révocation et bornes de quotas. | Non intégré au serveur ; magasin anti-rejeu du test volatile. |
| `kvp-lab` | CLI interactive pour ports virtuels, table MAC et distribution de trames ARP/IPv4 simulées. | Pas de pile IP ni de ping réseau réel. |
| API/Web `server/` | API locale authentifiée et auditée, lecture de l'état réel du moteur sur canal interne versionné ; console React français/anglais. | Hubs administratifs encore simulés ; pas de plan de contrôle produit. |
| `windows/driver` | Squelette NDIS et modèle de file mémoire testé en espace utilisateur. | NDIS non compilé/chargé ; aucune carte virtuelle créée. |

Le détail des preuves et du travail restant figure dans [l'état d'implémentation](docs/ETAT_IMPLEMENTATION.md) et le [dossier des deux VM](lab/evidence/phase3-qemu-two-vms/README.md). La [stratégie produit](docs/PRODUCT_STRATEGY.md) décrit la cible internationale et le [rapport Windows](docs/D02-WINDOWS-LAB.md) distingue les exigences des essais réellement effectués.

## Compiler et tester

Prévoir Rust avec `cargo`, `rustfmt` et `clippy`, ainsi qu'une chaîne native adaptée à la cible. Sur Windows, la voie recommandée pour un build reproductible est Rust cible MSVC avec les outils C++ Microsoft. La [procédure Windows](docs/BUILD_WINDOWS.md) précise les prérequis. La CI est configurée pour Windows/Linux et Rust 1.88/stable ; aucun run distant n'est encore disponible. Les dépendances sont figées dans `Cargo.lock`.

```powershell
./scripts/test.ps1
cargo build --workspace --locked
cargo run -p kvp-lab --locked
```

Sous Linux : `sh scripts/test.sh`. La CLI affiche `LAB_ONLY`. Dans la CLI, taper `scenario` pour une démonstration autonome, ou créer un hub avec `hub create organisation-demo hub-demo`, puis `port add 1 10`, `port add 2 10`, `allow 1 2`, `send 1 02:00:00:00:00:01 ff:ff:ff:ff:ff:ff`, `show fdb` et `show stats`. La sélection d'une organisation dans cette CLI n'authentifie aucun utilisateur.

Le transport dispose d'un binaire `kvp-quic-lab` et de tests qui utilisent des certificats de test éphémères et `127.0.0.1`. Son contrat et ses limites sont décrits dans [la documentation de la crate](crates/kvp-transport-quic/README.md). Aucun certificat de production ne doit être utilisé.

Le [service réseau de laboratoire](crates/kvp-server/README.md) explique la politique signée et le statut interne. Le [guide à deux VM](lab/linux/LABO_DEUX_VM.md), le [routeur IPv4](crates/kvp-router/README.md) et [l'API de laboratoire](server/control-api/README.md) détaillent les commandes et limites. Le mode non-loopback exige des adresses d'essai explicites et un environnement isolé sans lien physique.

## Architecture cible

Le commutateur L2 est indépendant de Windows : le service de laboratoire relie deux clients TAP Linux authentifiés à ses ports. La prochaine intégration Windows exige un pilote Ethernet virtuel construit, signé et testé séparément dans des VM autorisées. Le routeur L3 en mémoire doit encore être relié en continu à un port du service. L'API observe l'état réel du moteur mais ses commandes de hub restent fictives ; la HA avec fencing reste à développer.

Les contraintes et critères de développement sont dans [le backlog](backlog/LOTS_CODEX.md), [l'architecture](docs/ARCHITECTURE.md) et [la sécurité](docs/SECURITE.md). Toute expérience sur interface physique ou VLAN réel nécessite un chantier séparé et une autorisation explicite.
