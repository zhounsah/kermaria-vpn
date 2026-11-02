# Phase 10 — build DATA_TRIAL exact `8fab717`

Campagne `p10-final-ndis-8fab717-01` dans `KVP-WDK-BUILD-LAB`, le 2 novembre 2026. Source WDK figée : `8fab7177f9d5d9b2f3990ca14fbd1e9cb2b98830`. Archive Git SHA-256 `50A052A5100065F46EA8C9DC083D97A5B259CFB8E49E91AC304FE6EED8263076` ; 321 fichiers extraits et comparés dans l'invité. EWDK 26100.6584, x64, `KvpLabDataCandidate=true`, `KvpLabRealDataTrial=true`, `SignMode=Off`.

| Variante | Code | Avertissements | Erreurs | SYS SHA-256 | PDB SHA-256 |
|---|---:|---:|---:|---|---|
| Debug | 0 | 0 | 0 | `DC938F18486AF8BD5B18055F00D152DC61DE40EFF12B8D67E409FDB0ECB3A7F7` | `18EDA89CA87477FB23093B62A5D779E520F8F7F98138066C0B0AEEBBD22668AB` |
| Release | 0 | 0 | 0 | `ED201A2A8310C5640D304FB51B03BE89E81E1F801B9EDD790A5D64CA3CF7C149` | `C1F448511A60C9606A152B16B0E5CF4E1BEF38484D292C4909FDC2EFAF3A3D64` |

Les artefacts SYS/PDB sont conservés hors Git dans `%LOCALAPPDATA%\KermariaVPN\BuildRuns\p10-final-ndis-8fab717-01\artifacts\{Debug,Release}`. `trial-manifest.json`, `files-sha256.json`, les codes de retour, journaux et binlogs conservent les empreintes observées dans l'invité et après copie sur RDC-07. `scripts/Test-DataTrialBuildEvidence.ps1` et son selftest rendent tous deux 0 : `TrialBuild=PASS_LOCAL_AND_GUEST_HASH_MANIFEST`, `StandardCandidateWdk=STALE_FOR_CURRENT_SOURCES`.

Cette preuve porte sur la compilation. Aucun pilote signé, installé, chargé ou testé sous NDIS Windows ; `KVL1` et les données restent fermés.
