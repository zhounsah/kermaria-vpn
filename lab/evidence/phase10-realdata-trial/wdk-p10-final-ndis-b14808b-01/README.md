# Phase 10 — DATA_TRIAL exact `b14808b`

Source pilote `b14808b54a7fb6f99e8ed05acb429bd06dc47f48` : commit interne du propriétaire exact, renouvellement KVR1 actif et handler/codec ACK KVL0 préparés derrière `recovery_ready=0`. Le dispatch n'annonce pas la capacité KVL0 et ne rend aucun ACK positif. Archive Git SHA-256 `CE9F0AA179DDB230C0ACAB8919A8CE53A0DAD931491F34C80831AA6D627A5AF7` ; 329 fichiers extraits et comparés dans `KVP-WDK-BUILD-LAB`. Microsoft EWDK 26100.6584, x64, `KvpLabDataCandidate=true`, `KvpLabRealDataTrial=true`, `SignMode=Off`.

| Variante | Code | Avertissements | Erreurs | SYS SHA-256 | PDB SHA-256 |
|---|---:|---:|---:|---|---|
| Debug | 0 | 0 | 0 | `2B5015C80E494BEFD1AB6C35C436BE8FD98F07AA0D19C05D2A9E53175B841D5D` | `87FDBE93181DC1BE9310A271C92620A5D365CABDABADA05E52D6A297A072B40C` |
| Release | 0 | 0 | 0 | `4D1373622551EC5A1C9D29800CA3362A8497658E9F815656FC8FB497BEC27A27` | `511B6650D290C0A212EA3610342A879A82E6ED534A061DEB308FF7D05366DAAA` |

`run.json`, `trial-manifest.json`, `files-sha256.json`, les codes de sortie, logs et binlogs relient les artefacts de l'invité aux copies vérifiées sur RDC-07. Les SYS/PDB restent hors Git sous `%LOCALAPPDATA%\KermariaVPN\BuildRuns\p10-final-ndis-b14808b-01\artifacts\{Debug,Release}`. Le gate `Test-DataTrialBuildEvidence.ps1` rend 0 avec `TrialBuild=PASS_LOCAL_AND_GUEST_HASH_MANIFEST` ; standard/candidat restent périmés.

Ce build ne qualifie pas NDIS Windows. KVL1/ACK positif, récupération SCM, TX/RX et Connected restent fermés. Aucun pilote n'a été signé, installé ou chargé.
