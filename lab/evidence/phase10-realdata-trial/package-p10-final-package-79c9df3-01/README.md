# Phase 10 — paquet DATA_TRIAL `79c9df3`, non signé

Le paquet a été assemblé depuis le SYS Release du build `p10-final-ndis-79c9df3-01` et l'INF du commit source `79c9df3a90017e0f535e7f2e7f1b59f3b8d6e60c`. `InfVerif /w /v`, `Inf2Cat /nocat` et génération `Inf2Cat` ont chacun rendu 0 dans la VM WDK, sans erreur ni avertissement. `summary.json` et les journaux bruts conservent les empreintes de l'invité et de la copie locale.

| Fichier | Octets | SHA-256 |
|---|---:|---|
| `KermariaVpnLabDataTrial.inf` | 1414 | `1A9D9C37F60D5677C9468BF9AC6E0117EEF9E7FD25528BEA2FE23D05279EADE1` |
| `KermariaVpnLabDataTrial.sys` | 48128 | `7A3826BC8855A85E7A3C50C86811A7716404623E63EF99EA8C86A59AB4EE022A` |
| `kermariavpnlabdatatrial.cat` | 1243 | `98EF272AA109405CC432D4C3738709BF6DEECA1D080AEBCA1215CC76B737E0AE` |

Les trois fichiers sont hors Git dans `%LOCALAPPDATA%\KermariaVPN\BuildRuns\p10-final-package-79c9df3-01\package`, SHA-256 comparés au manifeste invité. SYS et CAT sont `NotSigned`. Aucune signature, installation ou charge n'a été tentée. La validité INF/catalogue ne qualifie pas le runtime NDIS. B conserve Secure Boot actif, sans voie Hardware Developer Center disponible.
