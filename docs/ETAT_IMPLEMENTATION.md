# État d'implémentation — 31 octobre 2026

**Périmètre : laboratoire `LAB_ONLY`, sans changement de HOME.BZH ni de SoftEther.** Cette page distingue le code compilé et testé des prototypes, des études et des composants non développés. Kermaria VPN n'est pas prêt pour la production ni pour la vente.

## Résultat vérifié sur ce poste

Windows x64, Rust `1.99.1` cible GNU, llvm-mingw `20261020` ; dépendances fixées par `Cargo.lock`. La chaîne GNU et son archive sont décrites dans [BUILD_WINDOWS.md](BUILD_WINDOWS.md). Commandes exécutées depuis la racine :

| Vérification | Résultat |
|---|---|
| `cargo fmt --all -- --check` | Réussi après formatage des crates. |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | Réussi, aucun avertissement. |
| `cargo test --workspace --locked` | **26 tests réussis**, zéro échec. Inclut tests unitaires, isolation entre organisations et processus QUIC distincts sur boucle locale. |
| `cargo build --workspace --locked` | Réussi ; bibliothèques et binaires de laboratoire compilés. |
| CLI `kermaria-lab`, commande `scenario` | Exécutée : distribution de trames ARP/IPv4 simulées et FDB affichée. Ce n'est pas un vrai ping IP. |
| CI Windows/Linux | Fichiers présents ; exécution distante **non vérifiée**. |
| Rust 1.88 annoncé dans les manifests | Compatibilité minimale **non exécutée** ; seule 1.99.1 a été testée. |
| Pilote Windows/WDK, Windows Server 2025 | **Non compilé, non installé, non testé.** |

## Fonctionnalités réalisées

| Lot | Statut réel | Preuve et limites |
|---|---|---|
| A — socle | **Compilé et testé** | Workspace de cinq crates, `Cargo.lock`, CI multi-OS, scripts, contrats Rust/JSON v1 et v2 ; v2 ajoute `organization_id` obligatoire et un objet organisation. Refus des champs inconnus et de version incorrecte avec tests. Les schémas ont été vérifiés syntaxiquement ; conformité JSON Schema contre tous les objets non testée. |
| A — contrôle de périmètre | **Prototype compilé et testé** | `kvp-core` refuse par défaut et compare organisation authentifiée/objet et port/hub. L'identité authentifiée, l'autorisation réelle, les politiques signées et l'audit persistant manquent ; ces fonctions ne sont pas câblées dans un service. |
| B — commutation L2 | **Compilé et testé en mémoire** | Ethernet II et 802.1Q à tag unique, limites de taille, VLAN access/trunk, FDB par hub bornée avec aging, unicast connu/inconnu, broadcast/multicast, ACL directionnelles fermées par défaut, source MAC optionnelle, compteurs et limites de débit. `Fabric` indexe les hubs par `(organization_id, hub_id)` et les tests vérifient l'absence de remise entre organisations. Filtres DHCP/RA optionnels expérimentaux ; pas de détection de boucle distribuée validée. |
| B — CLI | **Compilée et exécutée** | `kermaria-lab` crée et sélectionne des hubs d'organisations, ajoute des ports, autorise une remise, envoie une trame simulée et affiche FDB/statistiques. La sélection d'organisation dans la CLI est libre et ne vaut pas authentification. ARP et IPv4 sont des types de trame simulés, pas une pile IP. |
| C — QUIC/TLS 1.3 | **Compilé et testé sur boucle locale** | `quinn`/`rustls`, mTLS, vérification du nom serveur, ALPN et format de laboratoire v2, association exacte certificat/organisation/hub côté serveur, trames bornées sur flux fiable, délais et refus d'une autre organisation. Tests certificats/nom/hub/version invalides et échange bidirectionnel entre deux processus. Un test croisé connecte explicitement QUIC à `Fabric`/`Hub` en mémoire et vérifie l'ACL. [ADR-001](ADR-001-TRANSPORT.md) décrit la décision ; il n'existe pas encore de service VPN intégré. |
| D00 — pilote Ethernet Windows | **Étude documentée** | [ADR-002](ADR-002-PILOTE-WINDOWS.md) compare NDIS/NetAdapterCx, signature, HVCI et plan VM deux cartes. Aucun outil WDK/MSVC utilisable n'a été trouvé dans les emplacements inspectés ; aucun projet pilote n'a été compilé ni installé. |
| Orientation produit | **Documentée, contrats partiels testés** | [PRODUCT_STRATEGY.md](PRODUCT_STRATEGY.md) fixe cible auto-hébergée, internationale et multi-organisations ; [inventaire de licences](DEPENDANCES_LICENCES.md) généré pour les 89 dépendances Cargo résolues. La revue juridique et la preuve d'isolation de bout en bout restent à faire. |

## Limites de sécurité et de fonctionnement

- La session QUIC de labo n'écoute que `127.0.0.1` ou `::1` et s'appuie sur des certificats fournis à l'appelant. Il manque PKI, stockage des clés, rotation, révocation, contrôle utilisateur/appareil, politique signée, anti-DoS global, audit, métriques, heartbeat et reconnexion. Les trames passent sur un flux ordonné ; QUIC DATAGRAM, MTU/fragmentation et tests de perte ne sont pas réalisés.
- Le binding organisation/hub du transport et l'isolation `Fabric` sont des primitives. Le test croisé les assemble, mais aucun orchestrateur ne relie durablement identité, droits, port virtuel, session et journal. Un appelant interne mal autorisé peut encore choisir le contexte de `Fabric` ; ne pas exposer cette API directement à des clients.
- Le switch n'utilise aucune NIC réelle. Ses gardes DHCP/RA et MAC, son plafonnement et son test de trames arbitraires sont des protections de prototype ; ils ne constituent ni fuzzing exhaustif ni preuve de sûreté d'un bridge physique ou d'une topologie HA.
- L2 par défaut est présent en mémoire ; le **routeur L3 natif**, DNS, routes aller/retour, split/full tunnel et IPv6 opérationnel sont **non développés**. Une interface de type routeur dans un enum ne constitue pas un routeur IP.
- Les cartes Ethernet virtuelles Windows, driver, IPC agent↔pilote, service Windows, agent/client WinUI, API administrative, console Web, RBAC complet, HA avec fencing, IKEv2/IPsec, Always On et secours Tailscale sont **non développés**. Aucune capacité de cohabitation ou migration SoftEther n'a été testée.
- Les contrats v1 restent dans le dépôt pour lecture de compatibilité, mais ne portent pas d'organisation obligatoire. Le protocole transport de laboratoire v2 refuse v1 ; aucune migration automatique n'existe.

## Prochains travaux ordonnés

1. Construire l'orchestrateur serveur de laboratoire : identité attestée, attribution organisation/hub/port côté serveur, branchement continu QUIC↔switch, journal structuré sans secrets, quotas et cas dégradés. Ajouter tests d'intégration multi-processus avec deux clients et refus croisés.
2. Développer le routeur L3 autonome en mémoire et ses tests routes/ACL/MTU, sans bridge physique. Mettre en place fuzzing suivi sur parseurs et entrées de protocole.
3. Concevoir API administrative versionnée et authentifiée avec RBAC, idempotence/anti-rejeu et audit append-only ; backend de test et UI explicitement simulée, textes fr/en. Préparer configuration initiale auto-hébergée sans AD/UniFi/Hyper-V.
4. Réaliser D01–D03 sur VM Windows dédiée seulement après installation d'une chaîne WDK vérifiée et décisions de signature ; montrer deux adaptateurs Ethernet distincts avant toute connexion à un VLAN physique.
5. Étudier puis prouver bridge de laboratoire et HA avec témoin/fencing, routeur L3 vers hub L2, puis IKEv2 interopérable. Les changements HOME.BZH exigent une autorisation séparée et un plan de retour arrière.
6. Avant distribution : revue des licences/notices et droit applicable, qualification Windows, installateurs et mises à jour signées, documentation générique, campagne sécurité multi-organisations, audit indépendant et politique de maintenance.

## Risques et dépendances

| Risque ou dépendance | Impact / état |
|---|---|
| Pilote Ethernet Windows et signature | Conditionne les vraies cartes client ; compatibilité Server 2025/HVCI/Secure Boot non prouvée. |
| Propriété unique des bridges HA | Risque de boucle L2 ; aucun bridge physique autorisé avant quorum, fencing et partition testés. |
| Identité et politique multi-organisations | Les primitives de labo sont présentes, mais l'isolation produit complète exige contrôle côté serveur, stockage et audit. |
| Transport public | Certificats, révocation, anti-DoS, pertes et opérations de reconnexion absents ; rester sur loopback. |
| Standard IKEv2/IPsec | Exigence de remplacement final, mais serveur interopérable non développé. |
| Licences et maintenance commerciales | Inventaire indicatif disponible ; revue juridique, SBOM et chaîne de mise à jour à établir. |
