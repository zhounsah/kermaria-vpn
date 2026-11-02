# Phase 10 — build DATA_TRIAL exact `e2a8b1c`

Source WDK `e2a8b1ca2bf6e6990bbb115c09fa864d57d8bcba`, incluant la révocation avant l'attente CLEANUP, compilée dans la VM privée `KVP-WDK-BUILD-LAB`. Archive Git SHA-256 `3DC6652808F56EAA75FA72473785F088DAB73BAD7259E66C11EF4F27248F4C20` ; 322 fichiers extraits et vérifiés. EWDK 26100.6584, x64, `KvpLabDataCandidate=true`, `KvpLabRealDataTrial=true`, `SignMode=Off`.

| Variante | Code | Avertissements | Erreurs | SYS SHA-256 | PDB SHA-256 |
|---|---:|---:|---:|---|---|
| Debug | 0 | 0 | 0 | `2402502C1BDEDE8090FCC4919010E6E1E033CE465B90126ACFFEC0494C924A31` | `A30E52FC59F763F3C4B6E3B51DB5FCC89F892AB6D4F11699DA24F6A9BB693E30` |
| Release | 0 | 0 | 0 | `BC69EC0D244943A97A7484B190AAE6E0D23EB337608A5ECC006204EFCA01A060` | `2835EB4540A61167560E3C4C84565DB6E8E2BCBBDECEBF8B45019329BAAE438C` |

Les quatre artefacts sont hors Git dans `%LOCALAPPDATA%\KermariaVPN\BuildRuns\p10-final-ndis-e2a8b1c-01\artifacts\{Debug,Release}`. Le manifeste, les codes de retour, les logs et binlogs archivés ici fixent les empreintes observées dans l'invité et vérifiées après copie sur RDC-07. Le gate DATA_TRIAL et son selftest rendent 0 pour cette source : `PASS_LOCAL_AND_GUEST_HASH_MANIFEST`. Standard/candidat restent `STALE_FOR_CURRENT_SOURCES`.

Ce build ne prouve ni ACK KVL1 ni admission, NDIS runtime ou tunnel. Aucun pilote signé, installé ou chargé.
