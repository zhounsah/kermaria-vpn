# DATA_TRIAL WDK distant — essai incomplet du 2 novembre 2026

L'administrateur du laboratoire a explicitement autorisé l'exécution distante DATA_TRIAL dans la seule VM `KVP-WDK-BUILD-LAB` par RDC-07 → KERMARIA-SRV-01 → PowerShell Direct, sans signature ni installation. Source pilote `24a9b7edc05a940e98ee391de49fc18e88385564`, HEAD du worktree au lancement `943f7b8`.

## Commande et prévol

`Invoke-Command -ComputerName KERMARIA-SRV-01`, vérification `Get-VM`, réseau Private et Secure Boot, puis `Invoke-Command -VMId e44d8b9f-0649-47e4-be63-065f9a761631` ; dans l'invité, contrôle de l'archive SHA-256 `3CB10966358841865A96074CD99404203D0019311C1E3D84A40DAC4492DBB76B` et de 297 fichiers extraits contre les entrées de l'archive. Aucun des 297 fichiers n'était manquant ou modifié ; le contrôle n'exclut pas les fichiers supplémentaires. Vérification d'absence des sorties prévues. Création puis lancement de `trial-authorized-remote.cmd` dans `C:\LAB_ONLY\wdk-p10-linkwired-24a9b7e-01` ; le fichier exact et les commandes MSBuild sont archivés ici.

L'environnement EWDK `26100.6584` a été initialisé. Le processus a renvoyé `Le processus ne peut pas accéder au fichier car ce fichier est utilisé par un autre processus.` ; le fichier concerné et l'origine du verrou sont inconnus. Aucun refus de contrôle de sécurité n'a été observé pendant cet essai. Pas de relance après l'erreur.

## Résultats réellement observés

- Debug : `trial-Debug.exitcode` contient `-1`, journaux texte et binaire vides ; SYS/PDB Debug absents. **Échec/non validé.**
- Le batch a pourtant poursuivi vers Release : erreur de conception de notre lanceur, `if errorlevel 1` ne détectant pas `-1`. Cette poursuite contrevenait à l'arrêt immédiat prévu. Aucune prétention d'arrêt correct.
- Release : le journal fait état de `La génération a réussi`, zéro avertissement, zéro erreur, et montre `KVP_LAB_REALDATA_TRIAL=1`. Le binlog et le SYS/PDB Release existent, mais **le code retour Release n'a pas été produit** ; le résultat complet n'est pas qualifié. Aucune cause du retour manquant n'est établie.
- SYS Release non signé (`Get-AuthenticodeSignature : NotSigned`), 51200 octets, SHA-256 `7382AD43343D7747C3B14A4B3EB487158A59B8A924D073C36EFA6F66697506D7`. PDB Release 815104 octets, SHA-256 `8720B9122EE1795B08042A65DE04CB24D270FD42CB04F0581429634378ADE926`.
- SYS/PDB sont conservés hors Git dans `%LOCALAPPDATA%\KermariaVPN\BuildRuns\p10-datatrial-24a9b7e-remote-01\artifacts` et dans la VM WDK ; tous les fichiers collectés ont été comparés en taille et SHA-256 entre invité et RDC-07. `collected-files.json` liste les empreintes ; les journaux vides sont préservés comme tels.
- `pwsh -NoProfile -File scripts/Test-DataTrialBuildEvidence.ps1` : code **2**, `MISSING_FOR_CURRENT_SOURCES`, `MatchingTrialManifests=0`, `TrialInstallAuthorized=false`. Aucun manifeste trompeur n'a été créé.

Les deux builds DATA_TRIAL ne sont pas qualifiés ; aucun pilote signé, installé ou chargé. Pas de VM cliente ou production HOME.BZH modifiée. Ne pas utiliser ce SYS pour une installation. Avant toute nouvelle tentative, identifier la cause du conflit d'accès et utiliser un lanceur qui contrôle explicitement tout code différent de zéro, y compris négatif, et conserve les codes des deux étapes.
