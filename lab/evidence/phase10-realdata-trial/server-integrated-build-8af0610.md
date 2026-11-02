# Phase 10 — binaires Windows serveur depuis la branche intégrée

Le 2 novembre 2026, branche `lab/p10-realdata-trial-01`, HEAD `8af0610948222d42504af508256db813ba5da45f`, arbre Git propre avant et après compilation. Sources et lockfile du checkout intégré :

| Fichier | SHA-256 des octets locaux |
|---|---|
| `crates/kvp-server/src/bin/kvp-server-lab.rs` | `0DBD505563C1A183ABAA7214FB9DDEE72AF7D177BE1936BC4E8CE0B535B7E6AE` |
| `crates/kvp-server/src/bin/kvp-crl-host-lab.rs` | `85A6805AA8C3D341457BB988E1F2B7AE8CAFE450D0F6C026661C4B700832B7FC` |
| `crates/kvp-transport-quic/src/lib.rs` | `B1D6D864F886C9353DF6D282D4D39F0FA7EE6363E65684D35884ADBBB16FE858` |
| `Cargo.lock` | `0E9253B603D460B74869E07103BADF5129BE26AA265F2A38DC8E62B9CF6FBF18` |

Windows natif, `cargo` 1.88.0, `rustc` 1.88.0, chaîne LLVM-MinGW déjà utilisée par `lab/interop/run.ps1` : `%TEMP%\kermaria-llvm-mingw\llvm-mingw-20261020-ucrt-x86_64\bin`. Commande de compilation :

```powershell
$llvm = Join-Path $env:TEMP 'kermaria-llvm-mingw\llvm-mingw-20261020-ucrt-x86_64\bin'
$env:PATH = "$llvm;$env:PATH"
$env:CARGO_TARGET_DIR = Join-Path $env:TEMP 'kvp-p10-integrated-target'
$env:RUSTFLAGS = '-C link-self-contained=yes -D warnings'
& (Join-Path $env:USERPROFILE '.cargo\bin\cargo.exe') +1.88.0 build --offline --locked --release -p kvp-server --bin kvp-server-lab --bin kvp-crl-host-lab
```

Premier essai sans LLVM-MinGW dans `PATH` : code 101, `dlltool.exe` introuvable. Après ajout du chemin documenté au `PATH` du seul processus, seconde compilation : code **0**. Aucun contrôle de sécurité ni politique d'exécution n'a été modifié.

| Binaire local, hors Git | Taille | SHA-256 vérifié après redémarrage de RDC-07 |
|---|---:|---|
| `%TEMP%\kvp-p10-integrated-target\release\kvp-server-lab.exe` | 8 864 749 | `62366D0B3FDBE11FEF8E0EA847278F2173978A5F04553A469087749211E7AEB9` |
| `%TEMP%\kvp-p10-integrated-target\release\kvp-crl-host-lab.exe` | 4 293 605 | `112243F135C361D9B9605920262FBD0E73515FC8BD7BDE32DC0068F1B95DF312` |

Vérifications sur ces deux EXE exacts depuis le checkout intégré, Windows local et adresses loopback :

- `phase10_split_mtls_windows_test.py CRL_HOST SERVER` : code 0, mTLS/TLS et admission KVP3 A/B, certificats distincts, chaînes Windows Online et deux consultations CRL ; handshakes observés 113 ms et 47 ms.
- `phase10_client_crl_windows_test.py CRL_HOST SERVER` : code 0, client A valide admis, A révoqué refusé avec B non révoqué admis, CRL expirée ou mauvaise CA refusée, CRL malformée/absente/configuration incomplète refusée avant démarrage.
- `phase10_split_mtls_b_isolated_test.py SERVER` : premier lancement avec deux arguments EXE refusé par l'usage (code 1, aucune session) ; lancement corrigé code 0, seul CDP B consulté alors que CDP A était inaccessible, handshake B observé 153 ms.

Les tests génèrent des certificats et clés temporaires hors Git et nettoient leurs processus en fin d'essai. Cette campagne ne démontre ni le provisionnement des VM, ni l'écoute sur `198.18.10.1`/`198.18.20.1`, ni les ACL NTFS des dossiers cibles, ni un tunnel NDIS. Les binaires ne sont pas installés ni transférés. Le refus historique de transfert de `ca.der` n'a pas été retenté.
