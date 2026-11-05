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