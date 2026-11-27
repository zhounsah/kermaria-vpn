# Kermaria VPN — prototype de laboratoire

Le [référentiel permanent](docs/context/README.md) contient la vision actuelle, les exigences, les décisions, les critères de recette et le plan de conformité. Pour connaître le niveau de preuve des capacités actuelles, consulter [l’état du projet](docs/context/PROJECT_STATE.md). Le tableau historique ci-dessous décrit le prototype initial.

> **Décision active du 14 novembre 2026 : SSL-VPN/TLS 1.3 sur TCP 443 devient le transport principal.** Développement QUIC/UDP suspendu, code conservé. Les anciennes preuves QUIC ne qualifient pas ce transport. Les phases 11/12 restent ouvertes jusqu'à la recette native complète ; aucun déploiement en production. Voir [décision, implémentation et critères](docs/REORIENTATION_SSL_TLS_20261114.md).

> **État validé au 4 novembre 2026 :** deux miniports Windows DATA_TRIAL ont transporté de vraies trames Ethernet via QUIC dans un laboratoire Hyper-V privé ; le client WPF a piloté Connecter/Déconnecter avec état natif, et QUAL/C2 ont obtenu des sessions simultanées. Cela **ne qualifie pas le produit en production**. La phase 10E de robustesse est temporairement suspendue. Prochain objectif : [Web Admin réel + enrôlement de clients](docs/ROADMAP_FONCTIONNELLE_APRES_MVP_20261104.md). Le tableau historique qui suit décrit la progression initiale et n'est pas un inventaire actuel.

Ce dépôt contient le moteur expérimental Kermaria VPN, destiné à devenir un produit autonome, auto-hébergé et multi-organisations. **Le L2 Ethernet et un chemin L3 IPv4 ont été démontrés séparément entre deux VM Linux de laboratoire** avec TAP, ARP, ping et captures QUIC. Le serveur et les VM étaient isolés de toute interface physique. Le code ne crée aucune carte Windows et n'installe aucun service de production.

## État des composants

| Composant | Fonction disponible | Limite principale |
|---|---|---|
| `kvp-protocol` | Contrats JSON/Rust v1 conservés et v2 avec organisation explicite ; validation de base. | Pas de signature ni de distribution de politique. |
| `kvp-core` | Refus par défaut et contrôles de périmètre organisation/port/hub. | Contrôles non raccordés à un orchestrateur ou audit persistant. |
| `kvp-switch` | Hubs Ethernet L2 isolés par organisation en mémoire, ports access/trunk, FDB bornée, ACL et garde-fous. | Pas de bridge physique, de pilote ni de garantie contre toutes les boucles. |
| `kvp-transport-quic` | Sessions QUIC/TLS 1.3 mutuelles, Streams opérationnels et prototype DATAGRAM `KVD1` distinct ; banc entre deux VM, diagnostic PMTU et mode LAB_ONLY à MTU déclaré. | DATAGRAM n'est pas branché au serveur ; une baisse sous la borne déclarée et une récupération automatique ne sont pas validées. Pas de PKI produit. |
| `kvp-server` | Service Linux LAB_ONLY : politique Ed25519 v2, journal de révisions HMAC sous Unix, ACL, routeur IPv4 optionnel, statut et première commande de hub vide authentifiés. | Pas de stockage Windows, protection contre restauration privilégiée du journal, administration complète ou qualification WAN. |
| `kvp-tap-linux` | TAP éphémère dans chaque VM après admission ; trames OS transportées via QUIC. | Aucun bridge physique, pas de reconnexion automatique. |
| `kvp-router` | Routeur IPv4 raccordé au serveur LAB_ONLY : interfaces virtuelles et ACL signées, ARP sollicité, TTL/ICMP/MTU ; preuve entre deux VM. | IPv6, routage indirect, fragmentation sortante et pile IP générale absents. |
| `kvp-policy` | Politique v2 signée intégrée : expiration, révision, révocation, rotation manuelle du signataire et journal authentifié sous Unix. | Rotation de la clé HMAC, ancrage externe anti-restauration et stockage Windows absents. |
| `kvp-lab` | CLI interactive pour ports virtuels, table MAC et distribution de trames ARP/IPv4 simulées. | Pas de pile IP ni de ping réseau réel. |
| API/Web `server/` | API locale authentifiée et auditée, lecture de l'état réel, création et suppression d'un hub administratif **vide** depuis la console français/anglais, rejouables après redémarrage. | Les hubs simulés restent distincts ; pas de ports/ACL administrables, déconnexion, compteurs de trafic ni plan de contrôle produit. |
| `windows/driver` | Squelette NDIS, composants préparatoires et candidat INX testés seulement avec faux NDIS ; procédure EWDK en VM préparée. | Aucun build WDK réel, SYS/INF/CAT validé, chargement ou carte Windows ; média EWDK et VM isolée manquants. |
| `windows/client` | Prototype WPF français/anglais en lecture seule, inventaire et IPC utilisateur testés, captures d'état indisponible. | Aucun service SCM, profil réel, pilote, découverte signée ni connexion VPN ; UI de la maquette seulement partielle. |

Le détail des preuves et du travail restant figure dans [l'état d'implémentation](docs/ETAT_IMPLEMENTATION.md), les campagnes intégrées [L2](lab/evidence/phase6-integrated-l2/README.md) et [L3](lab/evidence/phase6-integrated-l3/README.md), et le [diagnostic QUIC](lab/evidence/phase6-datagram-diagnostic/README.md). La [stratégie produit](docs/PRODUCT_STRATEGY.md) décrit la cible et le [rapport Windows](docs/D02-WINDOWS-LAB.md) distingue les exigences des essais réellement effectués.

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

Le commutateur L2 est indépendant de Windows : le service de laboratoire relie deux clients TAP Linux authentifiés à ses ports. Un routeur IPv4 optionnel relie des hubs distincts lorsque la politique signée le déclare. Les commandes administratives réelles créent et suppriment uniquement des hubs **vides**, sans port ni bridge. La prochaine intégration Windows exige un pilote Ethernet virtuel construit, signé et testé séparément dans des VM autorisées. Le client Windows actuel est en lecture seule ; la HA avec fencing reste une ADR à développer.

Les contraintes et critères de développement sont dans [le backlog](backlog/LOTS_CODEX.md), [l'architecture](docs/ARCHITECTURE.md) et [la sécurité](docs/SECURITE.md). Toute expérience sur interface physique ou VLAN réel nécessite un chantier séparé et une autorisation explicite.
