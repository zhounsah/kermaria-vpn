# DATA_TRIAL WDK : Debug et Release compilés sur source 24a9b7e

Campagne `p10-datatrial-24a9b7e-04`, VM isolée `KVP-WDK-BUILD-LAB` via RDC-07 → KERMARIA-SRV-01 → PowerShell Direct. Source pilote `24a9b7edc05a940e98ee391de49fc18e88385564`, archive SHA-256 `3CB10966358841865A96074CD99404203D0019311C1E3D84A40DAC4492DBB76B`, 297 fichiers extraits et vérifiés. Lanceur corrigé `scripts/WDK-DataTrial-Run-FileLog-LAB.cmd`, SHA-256 `0D36CFE933819E9BFB85F99ABA513B0B7C4E15411FFCC8808244A1ACA2AE2F00`.

## Diagnostic et correction

Deux campagnes antérieures avaient échoué en Debug avec `-1`, journaux texte et binaire vides, et message de fichier occupé sans chemin. `MSBuild.exe /version /nologo` a retourné 0. Dans une extraction neuve `...-03`, le même MSBuild Debug avec `/bl` mais **sans la redirection `>`/`2>&1` de cmd.exe** a réussi (code 0, binlog non vide). La campagne `...-04` conserve le binlog et fait produire le journal texte par le logger MSBuild (`/flp:LogFile=...;Verbosity=normal`, `/noconlog`) ; Debug et Release ont tous deux réussi. Cette comparaison désigne la redirection du shell comme cause probable du symptôme, mais le fichier verrouillé n'a jamais été identifié et une intermittence n'est pas totalement exclue. L'appel PowerShell Direct s'est encore clos par un message de fichier occupé **après** les deux builds et la restauration de politique ; la lecture indépendante des sorties dans la VM établit leurs résultats malgré ce code de transport final.

## Résultats vérifiés dans la VM

- `SetupBuildEnv` et `SetupVSEnv` : codes 0 ; EWDK `26100.6584`.
- Debug et Release x64 : codes 0 ; `KvpLabDataCandidate=true`, `KvpLabRealDataTrial=true`, `SignMode=Off`. Chacun : 0 avertissement, 0 erreur ; journaux et binlogs non vides.
- Debug SYS 51 200 octets : `85F89AFA331C0A3548576C59BEE9F76CA68926D94910689865DEBD560A32C567`. Debug PDB 806 912 octets : `BEF6DF63AA6CAB080D405123EC51CB6FEAF7E5B472BAB721797F8B3F1D8B03ED`.
- Release SYS 51 200 octets : `7AA94CAB84706B2BE2083886CB32DA0238D0D13D206ABAF0FCF12F782216BD75`. Release PDB 815 104 octets : `6E0B759CC74EAFB586AE195B90F3BB97ECB4B1FA09324B47BEC01008DF8866F3`.
- Les deux SYS : `Get-AuthenticodeSignature` = `NotSigned`.
- `Get-ExecutionPolicy` après le bloc `finally` : `Restricted`, valeur initiale restaurée ; `CurrentUser` remis à `Undefined`.

Les journaux, binlogs et codes bruts ont été copiés dans ce dossier et comparés en taille/SHA-256 entre VM et RDC-07. Les quatre SYS/PDB sont conservés dans la VM et hors Git sous `%LOCALAPPDATA%\KermariaVPN\BuildRuns\p10-datatrial-24a9b7e-04\artifacts\{Debug,Release}` ; leurs hash ont été comparés indépendamment. `files-sha256.json`, `artifacts-sha256.json` et `trial-manifest.json` donnent la provenance. `pwsh -NoProfile -File scripts/Test-DataTrialBuildEvidence.ps1` : code 0, `MATCHING_MANIFEST_REQUIRES_GUEST_HASH_CHECK` ; cette dernière vérification a été effectuée par lecture directe de la VM et comparaison des copies.

Compilation seulement : aucun pilote signé, installé ou chargé et aucune trame Ethernet Windows prouvée. `main`, les VM clientes et la production HOME.BZH sont hors de cette campagne.
