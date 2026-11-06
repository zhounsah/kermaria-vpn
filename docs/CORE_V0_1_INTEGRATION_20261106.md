# Core V0.1 — intégration du 6 novembre 2026

## Source intégrée

Dépôt pilote `lab/p10-realdata-trial-01`, base vérifiée `3450aa58ceb4840541fa7cd84aa54c510581c94b`. Les commits intégrés sont `da8af8e` (initialiseur LAB_ONLY chiffré), `aa31f40` (journaux Windows du banc serveur), `ed28d1d` (compatibilité client/10D) et `36c9d52` (état/documentation). Les agents ont travaillé dans des worktrees distincts. Le code de production serveur et pilote NDIS n'a pas été modifié par le correctif du banc ; la lecture du journal de contrôle ajoutée à `control.rs` est compilée uniquement pour les tests.

## Vérifications locales sur le pilote

| Contrôle | Résultat | Portée |
| --- | --- | --- |
| `cargo test -p kvp-server --lib --locked` | 16/16 PASS Windows GNU | Moteur et contrats, sans VM ni tunnel |
| `cargo build --release -p kvp-server --bin kvp-server-lab --bin kvp-crl-host-lab --locked` | PASS | Binaires locaux seulement |
| `KVPN_TEST_RUST=1` et suite `test_*.py` PKI | 19/19 PASS | CSR/CA/CRL/politique de test temporaires, validateur Rust réel ; aucune identité VM |
| `dotnet run -c Release --project windows/client/Kermaria.Agent.Tests/Kermaria.Agent.Tests.csproj` | PASS | Admission structurée, ACK forgé/expiré sur doubles ; aucun NDIS natif |
| `Build-CoreV01Client-LAB.ps1` | PASS, 386 fichiers et empreintes revérifiés | Paquet de composants `installable=false`, non déployé |

Pour Rust Windows, la reproduction a utilisé Cargo 1.99.1, LLVM/MinGW local, `CC=clang`, `CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER=clang` et `RUSTFLAGS=-C link-self-contained=yes`. Un premier `cargo test` sans ce dernier réglage a échoué au linker sur `libgcc_eh`/`libgcc` ; ce n'était pas un échec du code. Le test avec la chaîne documentée passe.

## Artefacts figés hors Git

Le serveur et le service CRL sont copiés dans `%LOCALAPPDATA%\KermariaVPN\BuildRuns\core-v01-native-20261106\artifacts\release-server-pilot-36c9d52`. Leur `manifest.json` nomme le commit exact `36c9d5220d3b864fdd06a2c212a339cbc63b7f2c`, porte `build_only_no_vm_deployment` et a le SHA-256 `54F14A86E86265A33B2D00E4F5A9B8F024C9D9FD53A17EEAC13C330D9449DDF5`.

| Binaire | Taille | SHA-256 |
| --- | ---: | --- |
| `kvp-server-lab.exe` | 9 991 680 | `7F4200D8CB682189863E14FEE36766CE970B7DC6FCA0E9B5C1974F600626A732` |
| `kvp-crl-host-lab.exe` | 4 254 208 | `3C8F95AC9406F21853CE8EBD46691D78446056BDC8446612DC1563D56B0B95BE` |

Le paquet client est dans `%LOCALAPPDATA%\KermariaVPN\BuildRuns\core-v01-native-20261106\artifacts\client-pilot-36c9d52`. Son manifeste SHA-256 est `29352876B644A29EF482B7CD5C4136F4A08AA6BB3CD85A30492B920ED70005D0` ; les 386 tailles/empreintes et le nombre exact de fichiers ont été revérifiés. L'EXE agent a le SHA-256 `706F23D786323A037ECC859C4B7FF66B1647AE624EC58EC7464AE433F31CBD6E` ; la CLI a `359E0E889A9042B4BF39798180254E892E51840E251FF00D8519EEFF72299FE3`. Ce sont des composants DEV, sans pilote, certificat, politique ni configuration active.

## Blocage exact et qualification

Le 4 novembre, la campagne 10D avait observé un vrai transport QUIC/mTLS, deux miniports et du trafic Ethernet/ICMP bidirectionnel ; ses identités et sa politique sont expirées. L'agent historique `10fd4d8` pouvait lancer automatiquement une session `--service-lab` avec variables SCM. L'agent Core actuel refuse cette session sans profil machine enrôlé. La matrice des exigences est dans `windows/client/CORE-V01-CLIENT-LAB.md`. Les deux clients DEV ont été observés précédemment avec miniports PnP `OK`, liens `Disconnected` et sans manifeste machine. Aucune de ces observations historiques ne vaut admission actuelle.

La tentative antérieure de création de CA de campagne par le wrapper CSR/CA avec nettoyage a reçu `blocked by policy` **avant lancement** du contrôle d'exécution Codex. L'initialiseur persistant livré ici est testé uniquement sur dossiers temporaires ; il n'a pas été invoqué pour émettre une nouvelle CA. Le réglage `approval_policy=never` est conservé. La condition externe non satisfaite est donc une **émission LAB_ONLY effectivement autorisée** permettant des certificats machine actuels, une CRL et une politique signée à origine approuvée. Les anciens certificats et pins ne peuvent pas être réutilisés. Aucune identité de production ne doit combler ce manque.

Sans ces identités, aucun déploiement ni essai natif de cette intégration n'a été lancé : pas de nouvelle session mTLS, de `Connected` service/pilote/serveur, d'ARP/ICMP 3/3, de révocation native ou de comparaison réseau après déconnexion. Les preuves du 4 novembre restent historiques. **Core V0.1 : GO LAB non acquis. GO production : non acquis. Phase 10E : suspendue.** Aucune VM DEV ni ressource HOME.BZH de production n'a été modifiée dans cette intégration ; aucun rollback VM n'a été nécessaire.
