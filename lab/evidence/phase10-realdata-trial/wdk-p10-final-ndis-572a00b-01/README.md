# Phase 10 — build DATA_TRIAL exact `572a00b`

Source pilote `572a00b3eae97eb5f9bc478d480680e4a2f163bf`. Prévol sur RDC-07 : branche `lab/p10-realdata-trial-01`, HEAD `3b5df0b07ee1c4cc78d5468d589fa000cf6ed61f`, worktree propre, RunId neuf et aucun processus de build observé dans KVP-WDK-BUILD-LAB. Le credential invité a été importé dans la session PowerShell autorisée, sans affichage ni export. Une seule campagne EWDK DATA_TRIAL Debug/Release x64 a été lancée avec `SignMode=Off`.

Archive Git SHA-256 `FDC0304F23AA183C4E4F0F3B6E3F775266805DC19D72C407A506C1AD93A7B174` ; **329 fichiers** extraits et comparés dans l'invité. Le SHA-256 du lanceur est `2E595F85103C25C7E3F9E520EE5E9E0C2561700E8C99A034687ADE14B2FF8A8F`.

| Variante | Code | Avertissements | Erreurs | SYS SHA-256 | PDB SHA-256 |
| --- | ---: | ---: | ---: | --- | --- |
| Debug | 0 | 0 | 0 | `99C81474749CB6C6493FF8C3E788C023051333EFC07BFFB200C31CD226396C64` | `C6D4B72EF528477086D66317861B85BFCCEC2448D31CC4FA2056876A39517873` |
| Release | 0 | 0 | 0 | `178BFB042BEDAF3BC8A8947DDFAC767A264BE54FAB8B73A68FB0E4CC683C5D7E` | `DD59C3E73AB93D3FAA7216832016CE716B4DF77456463CE2545A1806E4910C61` |

`run.json`, `trial-manifest.json`, `files-sha256.json`, les deux codes de sortie, journaux et binlogs relient le build invité aux copies vérifiées sur RDC-07. Les binlogs mesurent 326468 et 326427 octets. Les SYS/PDB restent hors Git sous `%LOCALAPPDATA%\KermariaVPN\BuildRuns\p10-final-ndis-572a00b-01\artifacts\{Debug,Release}`. Leur taille et SHA-256 ont été revérifiés localement contre le manifeste.

Le gate `scripts/Test-DataTrialBuildEvidence.ps1` a rendu **0** : `SourceCommit=572a00b3eae97eb5f9bc478d480680e4a2f163bf`, `TrialBuild=PASS_LOCAL_AND_GUEST_HASH_MANIFEST`, `MatchingTrialManifests=1`, `StandardCandidateWdk=STALE_FOR_CURRENT_SOURCES`, `TrialInstallAuthorized=false`. Il est en lecture seule. Aucun pilote n'a été signé, installé ou chargé. La compilation n'est pas une qualification NDIS Windows, ni une preuve de lien Connected ou d'Ethernet VPN.
