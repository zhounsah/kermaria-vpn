# Prévol INF DATA_TRIAL — LAB_ONLY, 2 novembre 2026

Le nouvel `windows/driver/package/KermariaVpnLabDataTrial.inx` référence
`KermariaVpnLabDataTrial.sys`, un catalogue distinct et la version
`11/02/2026,0.0.1.4`. Il conserve l'identité de laboratoire
`ROOT\KERMARIAVPNLAB` et le service `KermariaVpnLab`. Le fichier source a
SHA-256 `B1F850AE5756CB3206DCDFBE1545E9063F1AC04EF5C6BC9C8E50D2F0BC8AC918`.

Transfert de ce seul INF par le canal déjà autorisé RDC-07 → SRV-01 →
PowerShell Direct vers `KVP-WDK-BUILD-LAB`, UUID
`e44d8b9f-0649-47e4-be63-065f9a761631`. Copie invitée dans le nouveau
dossier `C:\LAB_ONLY\p10-trial-inf-preflight-81d8a83-01`, SHA-256 identique.
L'outil Microsoft EWDK
`D:\Program Files\Windows Kits\10\Tools\10.0.26100.0\x64\InfVerif.exe`
avec `/w /v` a rendu code **0**, « INF is VALID ». SHA-256 du journal invité
`InfVerif-w.log` :
`9893AE3AA18042CF888F8B7A6162412509F05961AF7489FEA4296224E069047E`.

Le SYS Release de `81d8a83` a ensuite été copié dans ce dossier invité après
contrôle de son SHA-256
`1A5E37AF561459640FF151B18BBD1B1EB1DD6C4CBB6580E495505863046D42D1`.
`Inf2Cat.exe /os:10_GE_X64 /nocat` et la génération du catalogue ont chacun
retourné **0**, sans avertissement. Le CAT généré est **NotSigned**, 1 243
octets, SHA-256
`332A94423CEF71A54E116EB46D3F1AC6B043456A652685D769FD5D4D42352C61`.
Journaux bruts transférés et comparés par SHA-256 :

| Journal | SHA-256 |
| --- | --- |
| `InfVerif-w.log` | `9893AE3AA18042CF888F8B7A6162412509F05961AF7489FEA4296224E069047E` |
| `Inf2Cat-nocat.log` | `8EC9ABC766F841EFC8750829D676FA33E5493F38B05FD0DD4928D566E2827F07` |
| `Inf2Cat.log` | `349A0553D145166E5E3A29B4CD46C459D7D60B09AE23FB8C3DC358F25A94DED0` |

Ce contrôle ne génère ni CAT signé, ni paquet installable. Aucune signature,
installation, charge, modification de la politique d'exécution ou opération
dans A/B n'a eu lieu. Le prochain build WDK doit archiver le commit exact
incluant cet INF et les éventuelles modifications noyau encore en cours.
