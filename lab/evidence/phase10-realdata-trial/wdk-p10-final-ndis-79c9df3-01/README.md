# Phase 10 — DATA_TRIAL exact `79c9df3`

Source WDK `79c9df3a90017e0f535e7f2e7f1b59f3b8d6e60c`, après préparation inerte du tuple de lien et fermeture KVR1/expiration. Build dans `KVP-WDK-BUILD-LAB`, EWDK 26100.6584, x64, `KvpLabDataCandidate=true`, `KvpLabRealDataTrial=true`, `SignMode=Off`. Archive Git SHA-256 `15B8F8E70A9765C0DA0DBE01E5AFA9B902F3970B34276263ED45F29CEA989BA3` ; 324 fichiers extraits et comparés dans l'invité.

| Variante | Code | Avertissements | Erreurs | SYS SHA-256 | PDB SHA-256 |
|---|---:|---:|---:|---|---|
| Debug | 0 | 0 | 0 | `7D406811E10055D4380D28D0E82698D58CAD1365B487680A8FFF840D8BB1B300` | `962C00CB98F969D334DBC3F4AE8A5CFDCC5492EC415574C04D1340895C6B4D00` |
| Release | 0 | 0 | 0 | `7A3826BC8855A85E7A3C50C86811A7716404623E63EF99EA8C86A59AB4EE022A` | `CF3BCDBA3DF2C3EE237F21E32DCB6524E5294D38581A673E221AB9B85A8ACF12` |

Le manifeste, les codes de retour, les logs et binlogs archivés ici lient les empreintes observées dans l'invité aux copies vérifiées sur RDC-07. Les quatre artefacts restent hors Git dans `%LOCALAPPDATA%\KermariaVPN\BuildRuns\p10-final-ndis-79c9df3-01\artifacts\{Debug,Release}`. Le gate DATA_TRIAL et son selftest ont rendu 0 pour ce commit : `TrialBuild=PASS_LOCAL_AND_GUEST_HASH_MANIFEST`, standard/candidat `STALE_FOR_CURRENT_SOURCES`.

Le pilote compilé refuse toujours KVL1, TX_PULL/RX_PUSH et le TX natif DATA_TRIAL. Aucun ACK, Connected, pilote installé ou tunnel Windows n'est prouvé par cette compilation.
