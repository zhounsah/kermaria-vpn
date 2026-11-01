# Compilation native Windows du serveur — LAB_ONLY

Le 1er novembre 2026, le binaire `kvp-server-lab.exe` a été compilé sur le poste Windows, sans déploiement ni exécution, depuis une archive Git figée `b7714e5f4ce61e26a438507daeb8cc1c34001286` contenant le workspace et ses crates. SHA-256 de l'archive : `1BB7CCF4A7F46BB4D72AE65E54DB3DAB0CC35B9FB7E7635C5C1A149E60870788`. L'extraction et les répertoires Cargo sont isolés sous `%TEMP%\kvp-native-server-b7714e5`.

Chaîne : Rust/Cargo `1.88.0`, hôte `x86_64-pc-windows-gnu`, clang llvm-mingw `23.1.4`, dépendances Cargo déjà en cache, `--offline --locked`. La commande réussie, depuis l'extraction, définit `CC=clang`, `CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER=clang`, `RUSTFLAGS=-C link-self-contained=yes` et un `CARGO_TARGET_DIR` distinct, puis exécute :

```text
cargo +1.88.0 build -p kvp-server --bin kvp-server-lab --release --offline --locked
```

Code **0**, binaire local `C:\Users\zhounsah\AppData\Local\Temp\kvp-native-server-b7714e5\target-native\release\kvp-server-lab.exe`, 8 390 656 octets, SHA-256 `F1D1D02E3DD518CCEEA7F009726A0AAD01C1680BD344725E4F497F0941D8B634`. Le [journal complet](build-native.log) comporte deux avertissements d'imports inutilisés dans `control.rs` sur Windows. Le binaire reste dans le dossier temporaire, hors Git.

Une première [tentative](build.log), avec `--target x86_64-pc-windows-gnu`, a échoué code **101** lors de l'édition de liens des scripts de build hôtes (`-lgcc_eh` et `-lgcc` introuvables) ; la commande réussie utilise la cible hôte Windows native sans cet argument explicite. Les deux résumés conservent séparément les résultats.

Cette preuve établit uniquement la compilation. `PersistentPolicyStore::open` sous `cfg(not(unix))` retourne `Error::Store`, ce qui ferme l'ouverture du journal de politique Windows ; le démarrage du serveur complet et ses sessions ne sont pas démontrés. Le journal administratif Windows est également non disponible dans cette source. Aucun réseau de recette, serveur déployé ou pilote n'a été modifié.

## Actualisation du 1er novembre 2026 : source 1ef6260
Le nouveau journal administratif Windows est implemente avec un fichier preprovisionne et un handle exclusif. Le binaire natif Release correspondant est compile depuis `1ef6260` (SHA-256 `F03CE6DEF5C6EF25E8E2299971E564A011997F3E31F4CA5DAE1F9B5EC6E25BDC`, 8538624 octets). Windows serveur 7/7, Windows politique 4/4, Linux serveur 8/8 ; KVP3 QUIC deux listeners sur loopback avec et sans journal administratif actif : code 0. Voir [preuves 1ef6260](1ef6260/README.md).
Cette campagne ne prouve ni un deploiement dans la VM Windows Server 2025, ni des sessions QUIC a travers les cartes Private Hyper-V, ni un pilote DATA_TRIAL NDIS fonctionnel. Les constatations du binaire historique b7714e5 restent archivees comme preuves de leur revision propre.

## Source 91b9dbb - journal administratif JSON strict
Voir `91b9dbb/README.md` et `91b9dbb/summary.json` : fail-closed sur CRLF et JSON non canonique, Windows 8/8, Linux 9/9, serveur Windows natif Release code 0, QUIC/KVP3 loopback avec journal actif code 0. Nouveau binaire SHA-256 `1912DFC0DCD14D5223758F22FA26692953BB6FB63EB9CFA1DC9E8AA240E9764A`. Encore NON deploye sur la VM KVP-P10-SERVER et aucune preuve de miniport DATA_TRIAL.
