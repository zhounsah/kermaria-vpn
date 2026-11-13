# DATA_TRIAL 24a9b7e — campagne distante après autorisation temporaire

Branche `lab/p10-realdata-trial-01`, HEAD de départ `c0f1434` ; source pilote `24a9b7edc05a940e98ee391de49fc18e88385564`. Cible unique `KVP-WDK-BUILD-LAB`, UUID `e44d8b9f-0649-47e4-be63-065f9a761631`, via RDC-07 → KERMARIA-SRV-01 → PowerShell Direct. L'administrateur a explicitement autorisé le changement temporaire `CurrentUser=RemoteSigned` pour le compte `KVPBuild` et son retour à `Undefined`.

## Commandes et résultats

Dans l'invité, les SHA-256 des scripts transférés ont été revérifiés : `Prepare-DataTrialRun-LAB.ps1` `C43945CF7290D168BA3D0C4976329EAEB92CA190606ABFF92996BA7B5D9C4AF4` ; `WDK-DataTrial-Run-LAB.cmd` `F894F745580A25CFA166C77F230B2A09D63CD7A179BBF26215CCC984D05EEC17`.

Avant le changement, `Get-ExecutionPolicy -List` : cinq scopes `Undefined`, effet `Restricted`. `Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned -Force` : `CurrentUser=RemoteSigned`, effet `RemoteSigned`. Le bloc `finally` a exécuté `Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy Undefined -Force` ; les cinq scopes sont redevenus `Undefined` et l'effet `Restricted` a été vérifié, même après l'échec du build.

Le préparateur `& C:\LAB_ONLY\Prepare-DataTrialRun-LAB.ps1 -RunId p10-datatrial-24a9b7e-02` a réussi : nouvelle extraction sous `C:\LAB_ONLY\wdk-p10-datatrial-24a9b7e-02`, archive SHA-256 `3CB10966358841865A96074CD99404203D0019311C1E3D84A40DAC4492DBB76B`, `EXTRACTED_FILES_VERIFIED=297`.

Le lanceur `& C:\LAB_ONLY\WDK-DataTrial-Run-LAB.cmd C:\LAB_ONLY\wdk-p10-datatrial-24a9b7e-02` a initialisé EWDK `26100.6584` et Visual Studio Developer Command Prompt. `trial-setup-build.exitcode=0`, `trial-setup-vs.exitcode=0`. Au démarrage de MSBuild Debug, l'appel distant a signalé : « Le processus ne peut pas accéder au fichier car ce fichier est utilisé par un autre processus. » `trial-Debug.exitcode=-1`; `trial-Debug.log` et `trial-Debug.binlog` ont chacun zéro octet. Le fichier verrouillé et le processus responsable ne sont pas identifiés par cette sortie. Aucun SYS/PDB Debug. **Le lanceur corrigé n'a pas lancé Release** : aucun journal, binlog, exitcode ou SYS/PDB Release.

Les six fichiers bruts sont archivés ici sans modification des octets ; `files-sha256.json` donne tailles et SHA-256 vérifiés dans l'invité puis sur RDC-07. SHA-256 du fichier Debug exitcode : `186A919B8C7CB84AEBF4E53C70CD1CC028A93A1D183EE29DD6E10CD18A714577` ; celui des journaux Debug vides est `E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855`.

`pwsh -NoProfile -File scripts/Test-DataTrialBuildEvidence.ps1` : code 2, `MISSING_FOR_CURRENT_SOURCES`, zéro manifeste DATA_TRIAL correspondant, installation non autorisée par le gate.

## État

Campagne **NON VALIDÉE**. Le refus PowerShell a été levé temporairement comme autorisé puis l'état initial a été restauré. Un conflit d'accès au lancement de MSBuild Debug reste à diagnostiquer ; ne pas réutiliser ce dossier ni supprimer ses preuves. Prochaine action prioritaire : observation approuvée du fichier et du processus verrouilleur au lancement MSBuild dans une future campagne neuve, avant toute nouvelle compilation. Aucun pilote signé, installé ou chargé ; aucune VM cliente ou production modifiée.
