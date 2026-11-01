# Phase 10 - serveur Windows natif et journal administratif LAB_ONLY

## Sources et chaine de compilation
- Sources exactes du serveur Rust : `1ef62603e6e41db92b0e304c116f00348c2f01cd` (`feat(server): journal administratif exclusif Windows LAB_ONLY`).
- Banc Python optionnel : `18c94387da37553d3bdf5a9573b6439b69e7d68d` (`test(server): exercer journal de controle Windows en QUIC natif`), sans modification de sources Cargo/crates.
- Outils : Rust/Cargo 1.88.0, hote x86_64-pc-windows-gnu ; LLVM-MinGW clang 23.1.4 ; Cargo `--offline --locked`, profile Release.
- Variables de compilation : `CC=clang`, `CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER=clang`, `RUSTFLAGS=-C link-self-contained=yes -D warnings`.
- Commande : `cargo +1.88.0 build -p kvp-server --bin kvp-server-lab --release --offline --locked`, code 0.
- Binaire uniquement sur RDC-07 : `%TEMP%\kvp-p10-server-1ef6260\release\kvp-server-lab.exe`, 8 538 624 octets, SHA-256 `F03CE6DEF5C6EF25E8E2299971E564A011997F3E31F4CA5DAE1F9B5EC6E25BDC`.
- Signature Authenticode : `NotSigned`, normal pour ce laboratoire ; aucun installateur ni pilote signe. L ancien binaire de staging `b7714e5` sur hote Hyper-V ne doit PAS etre confondu avec cette revision.

## Correctif Windows du journal administratif
- `crates/kvp-server/src/control.rs` accepte maintenant Windows avec fichier preexistant, handle exclusif `share_mode(0)` ; un second processus ne peut pas ouvrir le journal et le renommage est refuse pendant sa detention.
- Le fichier doit etre prepare dans un repertoire possedant des ACL appropriees avant le demarrage. Si absent, il est refuse et non cree automatiquement. Les symlinks du fichier sont refuses.
- Format des entrees, logique anti-rejeu, contoles d organisation et hash-chain restent communs aux impl├®mentations Windows et Unix.
- Le comportement Unix (`flock`, creation 0600, sync du repertoire) est preserve ; aucun des services HOME.BZH ou pilote NDIS ne sont modifies.

## Validations effectuees sur les sources corriges
- Windows natif (`cargo +1.88.0 test -p kvp-server --lib --release --offline --locked`) : **7/7**, code 0, `windows-server-tests.log`.
- Windows natif (`cargo +1.88.0 test -p kvp-policy --lib --release --offline --locked`) : **4/4**, code 0, `windows-policy-tests.log`.
- Linux WSL (`cargo test -p kvp-server --lib --offline --locked`) : **8/8**, code 0, `linux-server-tests.log` ; cache Cargo partage en lecture avec Windows, sans telechargement.
- Rustfmt 1.88.0 sur `control.rs` et `status.rs` : code 0, `rustfmt-check.log`.
- Banc .NET 10 + Python `dual_listener_v3_server.py` sur 127.0.0.1 et 127.0.0.2 : code 0, `quic-loopback-kvp3.log`.
- Le meme banc avec `KVPN_LAB_TEST_ENABLE_CONTROL=1` (journal administratif preprovisionne et jeton temporaire aleatoire) : code 0, `quic-loopback-with-control.log`.
- Les deux bancs KVP3 ont utilise le NOUVEAU binaire 1ef6260 et non le binaire 7666a49.
- Scenarios : deux clients .NET distincts, QUIC/TLS, trames synthetiques bidirectionnelles, refus MAC usurpee, isolation sans ACL ; refus de journal politique absent, IP de second listener identique et port occupe.
- Tous les ports reseau testes sont uniquement des ports eph├®m├¿res sur loopback 127.0.0.1 et 127.0.0.2, pas les IP des VM Hyper-V. Les sous-processus ont ete verifies termines et aucun repertoire temporaire de cle n etait present apres la campagne initiale.
- Le Python requis `cryptography 50.0.2` a ete installe dans un venv isole sous `%TEMP%\kvp-p10-harness-py-20261101`, sans toucher aux installations Python systeme.
- Resume machine lisible : `summary.json`. Le binaire, les clefs et les certificats temporaires ne sont pas ajoutes a Git.

## Limites et prochaines gates
- Il ne s agit PAS d un test QUIC entre les VM Windows A et B ; l usage de loopback local ne fournit aucune preuve du data-plane Hyper-V ou NDIS.
- Le nouveau binaire n a PAS ete transfere dans `KVP-P10-SERVER`, ni demarre comme service, ni signe. Le fichier de staging ancien sur l hote n a pas ete qualifie par SHA-256.
- Une deployment Windows Server 2025 validee doit controler SHA-256 dans l invite, ACL du dossier et fichier journal, CA mTLS/CRL, politique Ed25519 et liaisons UDP explicites 198.18.10.1/198.18.20.1.
- VBS/HVCI des VM B et serveur est actuellement inactif ; Secure Boot/vTPM est actif pour ces deux VM, mais A ancien reste Secure Boot Off.
- La compilation exacte du pilote NDIS `DATA_TRIAL` demeure NON VERIFIEE ; aucun ping ARP/ICMP via le miniport Kermaria n a ete realise.
- Aucune modification des services en production, VLAN, GPO, SRV-24/25 ou SoftEther.

## Reprise VM et preflight des identites (1er novembre 2026, 22h46)
Le binaire serveur exact a ete copie dans la VM KVP-P10-SERVER, avec hash SHA256 identique sur RDC-07, hote Hyper-V et invite ; smoke test CLI fail-closed sans parametres : code 1 attendu. Voir [preuve invite](guest-transfer.md).
Un nouveau jeu de certificats et une politique Ed25519 ont ete generes localement sur RDC-07, les validations cryptographiques partielles ont reussi et le dossier invite `config` est maintenant vide avec ACL heritages desactives, SYSTEM + Administrateurs uniquement. Le premier transfert de certificat a ete refuse par controles de securite de l outil ; aucun fichier de config n a donc ete copie. Voir [preflight et gates](fixture-preflight.md).
Les secrets et les fichiers de campagnes ephemeres restent hors Git. DATA_TRIAL et tunnel Windows A/B non qualifies.
