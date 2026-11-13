# Preuves locales — reprise QUIC/PKI LAB_ONLY

Relevé du 4 novembre 2026, 06:11–06:12 UTC. Branche isolée `codex/p10-reprise-quic-pki-20261104`, base propre `38cc22ef86102ddad68331daf41a4589a451375f`. Aucun accès invité, transfert, listener ni mutation VM durant ce lot. Les preuves d'état invité du rapport nocturne sont historiques.

## Provenance et résultats

| Contrôle | Résultat |
| --- | --- |
| Serveur historique `8af0610` présent dans `%TEMP%/kvp-p10-integrated-target/release` | SHA-256 `62366D0B3FDBE11FEF8E0EA847278F2173978A5F04553A469087749211E7AEB9` ; identique au rapport historique. `crates/kvp-server/src/lib.rs` a changé depuis : notamment traces et horodatage ; pas un build de la source présente. |
| Hôte CRL historique même répertoire | SHA-256 `112243F135C361D9B9605920262FBD0E73515FC8BD7BDE32DC0068F1B95DF312`. |
| Archive agent historique `p10d-release-40a394a-20261103` | SHA-256 `299F48976BAFFE4E50DF19ED305840707D38F6BB0C2B724110637AA930F3EBFF`. Le diff Git de `windows/client/Kermaria.Agent` entre `40a394a` et la base est vide, sans preuve de reproductibilité binaire ni de déploiement. |
| Source actuelle `Cargo.lock` | SHA-256 `0E9253B603D460B74869E07103BADF5129BE26AA265F2A38DC8E62B9CF6FBF18`. |
| Source actuelle `crates/kvp-server/src/lib.rs` | SHA-256 `2AEDFF6471D8126F7583E822861B1B2967544ACD932B6CB77F7481C253F60ED3`. |
| Source actuelle `crates/kvp-server/src/bin/kvp-server-lab.rs` | SHA-256 `0DBD505563C1A183ABAA7214FB9DDEE72AF7D177BE1936BC4E8CE0B535B7E6AE`. |

Avec Rust/Cargo 1.88.0 et LLVM-MinGW, build local `cargo +1.88.0 build --offline --locked --release -p kvp-server --bin kvp-server-lab --bin kvp-crl-host-lab` : **code 0**, `RUSTFLAGS=-C link-self-contained=yes -D warnings`, cible Cargo isolée `%LOCALAPPDATA%/KermariaVPN/BuildRuns/p10-reprise-quic-pki-20261104/cargo-target`. Résultat `release/kvp-server-lab.exe` : `57DB08309A9B89C970C4CC0F9DC699CA29B34051EF4AD0D059D1B7F112A0911B`; `release/kvp-crl-host-lab.exe` : `FCB535F86A23A49B836BE238ED9B383D1AF6A765CB5A2FE7D04AF6864847E4E7`.

Avec .NET SDK 10.0.403, `dotnet publish windows/client/Kermaria.Agent/Kermaria.Agent.csproj -c Release -r win-x64 --self-contained true -o <agent-publish>` : **code 0**, dossier `%LOCALAPPDATA%/KermariaVPN/BuildRuns/p10-reprise-quic-pki-20261104/agent-publish`. EXE `CD1CB3570E82FC4936A207A9EBA1D3A8EA6148170E6FC0F0E06F50C652D16ADE`, DLL `32D3D2E146077C101D0945685D8974D23D3EE5EE404686A548914ECAD8868AF9`, `msquic.dll` `7B32A336B638570BFF7B2F4782EBDC05B8C70FAC76FDB412F3E8A3C181C32A61` ; `Get-AuthenticodeSignature` indique `Valid` pour cette dernière. Ce contrôle ne signe pas l'agent et ne démontre pas l'exécution SCM. L'invocation initiale `rustc`/`cargo` par nom dans le PATH a échoué lors du seul relevé des versions ; vérification réussie par chemins `%USERPROFILE%/.cargo/bin` ensuite. Les builds eux-mêmes utilisaient déjà le chemin explicite.

Le test local ciblé `cargo +1.88.0 test --offline --locked -p kvp-server --lib generation_tests::frame_trace_identifies_local_stage_without_payload`, avec le même environnement isolé, a retourné **code 0 : 1 réussi, 0 échec, 9 filtrés**. Il vérifie le format d'une trace synthétique sans charge utile, pas le relais ni le réseau.

Pas de nouvelles CA, CRL, politique ou clés : les valeurs et MAC nécessaires dépendent de G1/G2, et les fixtures sont de courte durée. Pas de test mTLS actuel ; les codes et tests négatifs futurs figurent dans le [plan](../../../../docs/PHASE10D_QUIC_PKI_REPRISE_20261104.md). L'ancien témoin de serveur fige une autre empreinte. Aucun des hashes ci-dessus ne constitue une preuve d'identité d'un processus en VM.
