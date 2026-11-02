# DATA_TRIAL : nouvelle campagne refusée par la politique PowerShell invitée

Date : 2 novembre 2026. Branche `lab/p10-realdata-trial-01`, HEAD avant intervention `e40e94e`. Source pilote exacte : `24a9b7edc05a940e98ee391de49fc18e88385564`. VM cible : `KVP-WDK-BUILD-LAB` UUID `e44d8b9f-0649-47e4-be63-065f9a761631`, atteinte par RDC-07 → KERMARIA-SRV-01 → PowerShell Direct.

## Opérations réellement exécutées

- `pwsh -NoProfile -File scripts/Test-DataTrialRunner-Regression.ps1` : code 0 ; simulations `-1` et `1` arrêtent avant Release, `0` autorise Release.
- `Get-FileHash` des deux scripts sur RDC-07 ; transfert en mémoire par `Invoke-Command -ComputerName KERMARIA-SRV-01`, puis `Invoke-Command -VMId ...` et écriture dans `C:\LAB_ONLY` de la VM WDK. Empreintes SHA-256 vérifiées dans la VM :
  - `Prepare-DataTrialRun-LAB.ps1` : `C43945CF7290D168BA3D0C4976329EAEB92CA190606ABFF92996BA7B5D9C4AF4` ;
  - `WDK-DataTrial-Run-LAB.cmd` : `F894F745580A25CFA166C77F230B2A09D63CD7A179BBF26215CCC984D05EEC17`.
- Tentative de lancer `& 'C:\LAB_ONLY\Prepare-DataTrialRun-LAB.ps1' -RunId 'p10-datatrial-24a9b7e-02'` dans la VM : `SecurityError`, « Impossible de charger le fichier … car l’exécution de scripts est désactivée sur ce système ». L'appel distant a retourné 1. **Arrêt immédiat ; aucun autre mode d'exécution essayé.**
- Lecture seule après refus : `Get-ExecutionPolicy` = `Restricted`. `Get-ExecutionPolicy -List` : MachinePolicy, UserPolicy, Process, CurrentUser et LocalMachine tous `Undefined`. La politique effective bloque le script ; aucune politique n'a été modifiée.
- Lecture seule : archive source encore présente, SHA-256 `3CB10966358841865A96074CD99404203D0019311C1E3D84A40DAC4492DBB76B`. Le répertoire inédit `C:\LAB_ONLY\wdk-p10-datatrial-24a9b7e-02` n'existe pas. Aucun code retour Debug ou Release.
- `pwsh -NoProfile -File scripts/Test-DataTrialBuildEvidence.ps1` sur RDC-07 : code 2, `MISSING_FOR_CURRENT_SOURCES`, zéro manifeste DATA_TRIAL correspondant, `TrialInstallAuthorized=false`.

## Conclusion et prochaine action

Le nouveau défaut n'est pas un verrou de fichier : la politique PowerShell de la VM a refusé le préparateur **avant extraction et avant MSBuild**. Aucun SYS/PDB nouveau, aucun journal de compilation, aucune signature, installation ou chargement. L'autorisation de compilation distante accordée par l'administrateur ne modifie pas la politique effective de l'invité. Il faut une décision administrative explicite sur une méthode **conforme à cette politique** pour exécuter le préparateur dans la VM ; ne pas imposer `ExecutionPolicy Bypass`, changer la politique, renommer ou reformuler le script pour passer outre ce refus. Une fois cette voie approuvée, créer une campagne neuve et distincte, puis exécuter le lanceur corrigé.
