# Compilation DATA_TRIAL de la source pilote `81d8a83` — LAB_ONLY

Le 2 novembre 2026, branche `lab/p10-realdata-trial-01`. La source WDK exacte
est `81d8a8351ca24e8cba65391bbd1ddd8f3de9839b`, dernier commit qui modifie
les fichiers pilote `.c/.h/.inc/.vcxproj/package`. Le service intégré est au
commit `423ea8b60ee53d25bb91e15dad0b61f6f6b5f383`. Aucune source pilote
non committée n'a été incluse dans l'archive.

## VM et méthode

- `KVP-WDK-BUILD-LAB`, UUID `e44d8b9f-0649-47e4-be63-065f9a761631`,
  vSwitch `vSwitch-KVP-WDK-LAB` de type `Private`, via RDC-07 → SRV-01 →
  PowerShell Direct. Aucun transfert vers A, B ou une ressource de production.
- Archive `git archive` de `windows/driver` : SHA-256
  `BBB11F60DB16E4109C53605F77551C98D6A263483E2E7665E46D4EFD023DEFC0`.
  L'invité l'a vérifiée puis a comparé les 320 fichiers extraits à leurs entrées ZIP.
- Nouveau dossier invité `C:\LAB_ONLY\wdk-p10-final-ndis-81d8a83-02`.
  Microsoft EWDK `26100.6584`, x64, `KvpLabDataCandidate=true`,
  `KvpLabRealDataTrial=true`, `SignMode=Off`, `/m:1 /nr:false`.
- Lanceur `scripts/WDK-DataTrial-Run-Capture-LAB.cmd` : SHA-256
  `2E595F85103C25C7E3F9E520EE5E9E0C2561700E8C99A034687ADE14B2FF8A8F`.
  Il produit un binlog par configuration ; le contrôleur capture séparément sa
  sortie console et le code brut. Les empreintes invité/RDC-07 sont comparées
  dans `files-sha256.json` et `trial-manifest.json`.

| Configuration | Code | Avertissements | Erreurs | Binlog |
| --- | ---: | ---: | ---: | ---: |
| Debug | 0 | 0 | 0 | 326 414 octets |
| Release | 0 | 0 | 0 | 326 326 octets |

| Fichier hors Git | Debug SHA-256 | Release SHA-256 |
| --- | --- | --- |
| `KermariaVpnLabDataTrial.sys` | `936F1F7DFC6198ECDDEF7BC879C824A42A9CEC78476652488CE98EC90E44A1AF` | `1A5E37AF561459640FF151B18BBD1B1EB1DD6C4CBB6580E495505863046D42D1` |
| `KermariaVpnLabDataTrial.pdb` | `D649DA0323FA170B2031F56B90D9675CB8BA4A4349AA0D3C3C5602B5A6161623` | `A9AAF8C5AE7E81AFFBDE8B0B6B554CFB7F83624DBE8B1C3C51286A0207705BB2` |

Copies RDC-07 :
`%LOCALAPPDATA%\KermariaVPN\BuildRuns\p10-final-ndis-81d8a83-02\artifacts\{Debug,Release}`.
Les SYS sont `NotSigned`. Ils n'ont été ni installés ni chargés. Les journaux,
binlogs et manifestes restent dans ce dossier de preuve. La commande
`powershell.exe -NoProfile -File scripts/Test-DataTrialBuildEvidence.ps1`
retourne 0, `TrialBuild=PASS_LOCAL_AND_GUEST_HASH_MANIFEST`,
`StandardCandidateWdk=STALE_FOR_CURRENT_SOURCES` et
`TrialInstallAuthorized=false`. Le selftest du gate retourne 0.

## Essai incomplet conservé

Le premier dossier invité `wdk-p10-final-ndis-81d8a83-01` a initialisé EWDK/VS
avec codes 0, puis MSBuild Debug a retourné `-1` avec journaux vides et erreur
« fichier utilisé par un autre processus ». Release n'a pas été lancé. Le
diagnostic sur les mêmes sources a montré Debug code 0 sans logger, puis code 0
avec un seul binlog. Le run `-02` a donc utilisé un mode de capture distinct.
Le fichier verrouillé exact reste inconnu ; aucune protection ni politique
d'exécution n'a été désactivée. Ne pas effacer ou réutiliser le run `-01`.

## Portée

Ce build confirme la compilation des sources fail-closed actuelles. Il ne
qualifie pas le lien Connected, TX_PULL, RX_PUSH, ARP, ICMP, Pause/Halt sous
NDIS réel ou Driver Verifier. KVL1 ne fournit toujours aucun ACK noyau, et
l'admission reste refusée. Le service SCM reste fermé avant KVA1. La recette
QUIC synthétique inter-VM reste la preuve séparée
[`intervm-quic-20261102-a1`](../intervm-quic-20261102-a1/README.md).
