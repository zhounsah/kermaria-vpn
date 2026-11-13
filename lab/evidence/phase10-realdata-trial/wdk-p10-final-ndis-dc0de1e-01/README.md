# Phase 10 — DATA_TRIAL exact `dc0de1e`

Source pilote `dc0de1e69e95fc8dc6d0f27abf6ba6440fd468bf`, renouvellement conjoint du bail et du propriétaire préparé. Archive Git SHA-256 `61FC7FD6DDED1AC339296FAB75714AC4609C0BD55758EC1E64534B7345C238F8` ; 324 fichiers extraits et comparés dans `KVP-WDK-BUILD-LAB`. Microsoft EWDK 26100.6584, x64, `KvpLabDataCandidate=true`, `KvpLabRealDataTrial=true`, `SignMode=Off`.

| Variante | Code | Avertissements | Erreurs | SYS SHA-256 | PDB SHA-256 |
|---|---:|---:|---:|---|---|
| Debug | 0 | 0 | 0 | `9842E633BFA2F9D473CC6017099244F9850E99E2585664DFDC7627357F83E977` | `7017B3119A709B51E91B298B051104944B63522A1C8F98BB5317165EE3087AA2` |
| Release | 0 | 0 | 0 | `223D107725DD0CF0CA7AE4C74D1729C5DCA9D570A795C87961C04726BC0DAC15` | `807272AFE08EFD7096D591E560BC814E8595A295CAA1BB19D31671D5515ACC67` |

`run.json`, `trial-manifest.json`, `files-sha256.json`, codes de sortie, logs et binlogs lient les artefacts invités à ceux copiés et vérifiés sur RDC-07. SYS/PDB restent hors Git sous `%LOCALAPPDATA%\KermariaVPN\BuildRuns\p10-final-ndis-dc0de1e-01\artifacts\{Debug,Release}`. Le gate `Test-DataTrialBuildEvidence.ps1` et son selftest ont chacun rendu 0 : `TrialBuild=PASS_LOCAL_AND_GUEST_HASH_MANIFEST`; standard/candidat sont périmés.

Le pilote reste fail-closed : KVL1, ACK positif, TX_PULL/RX_PUSH, admission et Connected ne sont pas ouverts. Cette compilation ne qualifie ni le runtime Windows ni le tunnel.
