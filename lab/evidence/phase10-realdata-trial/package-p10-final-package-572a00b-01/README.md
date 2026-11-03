# Phase 10 — paquet DATA_TRIAL non signé pour `572a00b`

Le paquet `p10-final-package-572a00b-01` a été créé dans KVP-WDK-BUILD-LAB avec le SYS Release du [build exact](../wdk-p10-final-ndis-572a00b-01/README.md). `InfVerif /w`, `Inf2Cat /nocat` et `Inf2Cat` ont rendu chacun **0**. `Signing=Off`, `DriverInstalled=false`.

| Fichier | Taille | SHA-256 | Statut |
| --- | ---: | --- | --- |
| `KermariaVpnLabDataTrial.inf` | 1414 | `1A9D9C37F60D5677C9468BF9AC6E0117EEF9E7FD25528BEA2FE23D05279EADE1` | vérifié |
| `KermariaVpnLabDataTrial.sys` | 73216 | `178BFB042BEDAF3BC8A8947DDFAC767A264BE54FAB8B73A68FB0E4CC683C5D7E` | non signé |
| `kermariavpnlabdatatrial.cat` | 1243 | `EB247832606F28463D2C4F7A8FF538BA1F72DD50841F95CDFFFB8457BBE51A5B` | non signé |

`summary.json` et les journaux contiennent les codes, chemins, tailles et SHA-256 comparés entre l'invité et RDC-07. Les fichiers INF/SYS/CAT restent hors Git sous `%LOCALAPPDATA%\KermariaVPN\BuildRuns\p10-final-package-572a00b-01\package`. Aucun pilote n'a été installé ou chargé ; ce paquet ne prouve pas le tunnel NDIS Windows.
