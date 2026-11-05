# Kermaria VPN — suivi Sprints 12.5 à 12.7
Ouverture : 6 novembre 2026. Aucun GO VPN natif n'est revendiqué.

## Départ
- Branche pilote lab/p10-realdata-trial-01 initialement au HEAD 4dca818, arbre propre.
- Travail initial Sprint 12.5 dans worktree codex/sprint12-openvpn-20261106.

## 12.5 — Contrat OpenVPN TUN/L3 (premier incrément)
- AccessProtocol::OpenVpn est sérialisé strictement en OPENVPN ; OPEN_VPN, PPTP et les valeurs inconnues sont refusés.
- Les schémas v2 gateway, session.access et access-observation autorisent maintenant cette valeur.
- OpenVPN ne peut pas être lié à un port Ethernet L2. Seul AccessBinding::Route passe l'évaluation structurelle.
- kvp-core interdit les associations de ports à tous les protocoles non-QUIC et vérifie organisation, passerelle, noeud, politique et route.
- Ces contrôles ne confèrent aucune authentification, aucun privilège réseau, aucune admission ni état Connected. Aucun backend OpenVPN n'est encore branché.

## Tests
- Sur RDC-07, Rust 1.88.0 Windows GNU : cargo +1.88.0 test --offline -p kvp-protocol -p kvp-core : exit 0, 9/9 tests (6 protocole, 3 core).
- cargo +1.88.0 fmt --all -- --check : exit 0.
- cargo +1.88.0 clippy --offline -p kvp-protocol -p kvp-core --all-targets -- -D warnings : exit 0.
- Schémas v2 parsés sans erreur avec ConvertFrom-Json ; aucun validateur JSON Schema complet exécuté.

## Reste à développer
- 12.5 : adaptateur OpenVPN externe maintenu, authentification de l'observation, mapping explicite session/organisation/route vers politique signée, audit et tests négatifs. TUN L3 d'abord, TAP/L2 séparé ; pas de code tiers GPL incorporé sans revue.
- 12.6 : adaptateurs SSTP RRAS et WireGuard, capacités et modèles de révocation distincts, tests de refus.
- 12.7 : intégration des états réellement observés Rust, API .NET et Web/WPF, selection explicite, fallback non dégradant, tests de provenance, routes/DNS.
- 12.2/12.3/12.4 restent non qualifiés en fonctionnement réel. PKI refusée et 10E suspendue.

## Périmètre
Aucune VM, aucun réseau ni production HOME.BZH modifié ; aucune clé privée ni certificat ajouté. Résultat limité aux contrats et aux tests locaux.
## Complément 12.5 — parseur OpenVPN status-version 3 (commit 433c6fb)

Un nouveau crate autonome kvp-openvpn-readonly est ajouté au workspace. Il ne dépend d'aucun binaire ni code source OpenVPN : il analyse un instantané tabulé status-version 3 complet, trouve par nom les colonnes Client ID, Bytes Received et Bytes Sent, et ne renvoie que ces données de diagnostic. Il refuse : entêtes manquants/dupliqués, sortie tronquée sans END, entrée après END, identifiants de clients répétés, entiers invalides ou débordés, tailles excessives, données NUL, lignes client mal formées. Les champs Common Name, Real Address et Username sont ignorés.

**Important :** un identifiant client OpenVPN peut être réutilisé ; cette observation ne prouve pas une identité, ne remplace ni une chaîne de confiance ni une politique signée, n'autorise aucune route et ne produit jamais Connected. Une future connexion à l'interface management devra être locale, authentifiée et restreinte par droits système, puisque l'interface management peut contrôler le serveur.

### Vérification du complément

- cargo +1.88.0 fmt --all : code 0.
- cargo +1.88.0 test --offline -p kvp-openvpn-readonly -p kvp-protocol -p kvp-core : code 0 ; 4 tests parseur, 6 protocole, 3 core = **13 réussis**.
- cargo +1.88.0 clippy --offline -p kvp-openvpn-readonly -p kvp-protocol -p kvp-core --all-targets -- -D warnings : code 0.
- Aucun test réseau, daemon OpenVPN, certification TLS, permission de route ni datapath réel ; ce complément reste **GO pour le parseur sur fixtures, NO-GO pour provider VPN utilisable**.

### Frontières restantes vers 12.7

12.5 : canal management sûr + identifiant/certificat vérifiés indépendamment, politique signée effective et application ACL/route. 12.6 : SSTP et WireGuard non livrés. 12.7 : exposition API/Web/WPF, états observés et contrôle des bascules non livrés. Always On 12.2, HA 12.3 et IKEv2 12.4 restent non qualifiés en natif. 10E suspendue. Aucune VM ni production modifiée.