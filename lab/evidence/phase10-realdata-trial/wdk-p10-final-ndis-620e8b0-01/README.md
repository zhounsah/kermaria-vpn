# Phase 10 — DATA_TRIAL exact `620e8b0`

Source pilote `620e8b0fd6835e1fb2bb0d04f8da435a4b85e381` : effets typés reliés aux producteurs TX, TX_PULL, RX_PUSH et worker RX, avec les gates de données toujours fermés. Archive Git SHA-256 `44FA7A5E1FAB61B7F2E829A8415F3915C52B26BD8F623906A02DCB530B42E75E` ; 329 fichiers extraits et vérifiés dans `KVP-WDK-BUILD-LAB`. Microsoft EWDK 26100.6584, x64, `KvpLabDataCandidate=true`, `KvpLabRealDataTrial=true`, `SignMode=Off`.

| Variante | Code | Avertissements | Erreurs | SYS SHA-256 | PDB SHA-256 |
|---|---:|---:|---:|---|---|
| Debug | 0 | 0 | 0 | `FB6FCE3B97BD8B1E8C1C4EFFD35951E2868B50A64212D69C82005C27554A7A31` | `A9C755CBD22F2D478CF7EBBC093C787D0CFDDC4872B4576D036647E4BB7367E3` |
| Release | 0 | 0 | 0 | `4D765A5D146262CF3F1AF91B1962D7F26E692423C082E92CC1A77E735AF0D2E8` | `A3C8EA4610F4654FE2AF8AE944786A6FDBC00232306A719F59C46EF06259ABEF` |

`run.json`, `trial-manifest.json`, `files-sha256.json`, codes de sortie, journaux et binlogs lient les artefacts invités à ceux copiés et vérifiés sur RDC-07. Les SYS/PDB restent hors Git sous `%LOCALAPPDATA%\KermariaVPN\BuildRuns\p10-final-ndis-620e8b0-01\artifacts\{Debug,Release}`. Le gate `Test-DataTrialBuildEvidence.ps1` et son selftest ont chacun rendu 0 : `TrialBuild=PASS_LOCAL_AND_GUEST_HASH_MANIFEST` ; standard/candidat sont périmés.

Le pilote reste fail-closed : KVL1, ACK positif, TX_PULL/RX_PUSH, admission et Connected ne sont pas ouverts. La réentrance Halt pendant SendComplete et l'ordre PauseComplete/PENDING restent à qualifier. Cette compilation ne démontre ni le runtime Windows ni le tunnel.
