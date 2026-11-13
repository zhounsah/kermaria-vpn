# Phase 10 — paquet DATA_TRIAL exact non signé `e2a8b1c`

Le paquet provient du build WDK `p10-final-ndis-e2a8b1c-01` et de l'INF du commit `e2a8b1ca2bf6e6990bbb115c09fa864d57d8bcba`. Dans `KVP-WDK-BUILD-LAB`, `InfVerif /w /v`, `Inf2Cat /nocat` et la génération `Inf2Cat` ont chacun rendu 0, sans erreur ni avertissement. Les journaux bruts et `summary.json` conservent chemins, tailles, SHA-256 invités et signatures.

| Fichier | Octets | SHA-256 |
|---|---:|---|
| `KermariaVpnLabDataTrial.inf` | 1414 | `1A9D9C37F60D5677C9468BF9AC6E0117EEF9E7FD25528BEA2FE23D05279EADE1` |
| `KermariaVpnLabDataTrial.sys` | 45568 | `BC69EC0D244943A97A7484B190AAE6E0D23EB337608A5ECC006204EFCA01A060` |
| `kermariavpnlabdatatrial.cat` | 1243 | `395FF3DDAC63AA0570E4EF3623A9BEC358D369BD529BC12E126E72225A350295` |

Les trois fichiers sont hors Git dans `%LOCALAPPDATA%\KermariaVPN\BuildRuns\p10-final-package-e2a8b1c-01\package`; leur SHA-256 local correspond au manifeste invité. SYS et CAT ont la signature `NotSigned`. Aucune signature, installation ou charge du pilote n'a été tentée. Ce paquet est fail-closed pour KVL1 et les données ; il n'autorise pas une recette Ethernet réelle. CLIENT-B conserve Secure Boot actif et aucune voie Microsoft Hardware Developer Center n'est disponible.
