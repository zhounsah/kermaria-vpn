# Hôte CRL Rust Windows autonome — preuve locale LAB_ONLY

L'orchestrateur indique avoir relevé dans l'invité `KVP-P10-SERVER` que `Get-Command` ne trouve ni `python`, ni `py`, ni `pwsh`, ni `dotnet` sur le PATH. Ce relevé est rapporté ici, sans nouvelle connexion à la VM. Il ne prouve pas l'absence de ces programmes hors PATH.

Le 2 novembre 2026, sur Windows 11 Entreprise build `26300`, un exécutable Windows x64 a été construit avec Rust/Cargo `1.88.0`, LLVM-MinGW et les dépendances déjà verrouillées : `cargo +1.88.0 build -p kvp-server --bin kvp-crl-host-lab --release --offline --locked`, `CC=clang`, linker `clang`, `RUSTFLAGS=-C link-self-contained=yes -D warnings`. Code **0**. Le binaire de 4 161 024 octets est conservé hors Git sous `%TEMP%\kvp-p10-crl-rust-target\release\kvp-crl-host-lab.exe`. Sa source correspond au commit contenant ce rapport ; aucun binaire n'est stocké dans Git.

Le [journal](windows-test-output.txt) documente le test du **binaire exact** : deux scénarios distincts avec hôte lié à `127.0.0.1` et `127.0.0.2`, deux CA et deux chemins CRL neufs, validation Windows `X509Chain Online/CustomRootTrust` et corrélation de chaque requête au listener attendu ; arrêt propre par EOF de stdin avec disparition des sockets. Un autre scénario lance l'hôte dans une console Windows isolée, envoie un vrai `CTRL_C_EVENT` et confirme code 0 ainsi que la réaffectation exclusive des deux adresses TCP. Les refus d'autorisation absente, hash erroné, dossier contenant un fichier supplémentaire, chemin HTTP étranger et second port occupé sont vérifiés ; EOF immédiat est aussi testé. Les fichiers générés sur disque par ce banc sont publics ; les clés des fixtures restent en mémoire.

Les [imports PE](pe-imports.txt) observés nomment des DLL Windows système (`bcryptprimitives`, `kernel32`, `msvcrt`, `userenv`, `ws2_32`, API set de synchronisation et `ntdll`), sans DLL Python, .NET ou MinGW externe. Cette observation, la compilation et l'exécution sur le poste ne démontrent pas la disponibilité des DLL, le démarrage ou le comportement dans l'invité Server 2025.

| Fichier | SHA-256 |
|---|---|
| `kvp-crl-host-lab.exe` | `6AE2679A31B77422E697A97332DBC90537D7314E15F2BB8E47627ED640FCB10D` |
| `kvp-crl-host-lab.rs` | `0FB3AB21F55C59DF2B674CEAF6B1E465773AC80DA45C615D5C0F194A83D04917` |
| `phase10_crl_rust_windows_test.py` | `3BB33D5981E02F8C7D7E9509DB74849D3811EE0427CA75E1D4B0C48A43B73454` |
| `windows-test-output.txt` | `C452E42F8A4AB3E0500AAC78ED008CD23118CA29311ACCAD3AC04AA4276D013C` |
| `pe-imports.txt` | `2E59A7269FDACBE26B2FF603B45326E5ABCF0229671D3180388A60D83C620BBC` |

Le binaire vérifie le hash fourni, mais pas la signature, le format DER ni la date de la CRL ; ces contrôles et la protection du dossier restent nécessaires avant lancement. Il n'a été ni transféré ni lancé sur une VM. Les deux tests X509 donnent chacun la priorité au CDP local accessible : ils ne démontrent pas le délai de bascule de B avec un premier CDP filtré, ni un handshake QUIC inter-VM. La [procédure](../../interop/tests/PHASE10-CRL-LAB.md) conserve ces limites et les étapes de retour arrière.
