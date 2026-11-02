# Phase 10 — prévol WDK distant en lecture seule

Branche `lab/p10-realdata-trial-01`, HEAD initial `c2a821881df2e2c439d82bb0fbd4d704299464d4`. Ce contrôle ne lance aucun compilateur et ne modifie pas la VM.

## Autorisation

`docs/PHASE10-DATA-TRIAL-BUILD-OPERATEUR.md` indique « Lancer depuis la console autorisée de la VM WDK » et subordonne l'exécution aux contrôles administratifs. `docs/REPRISE_AGENT_PHASE10.md` documente le refus antérieur de préparation d'un lanceur DATA_TRIAL et interdit de reformuler une commande refusée pour contourner les contrôles. Le lanceur existant `windows/driver/invoke-ewdk-memory-lab.ps1` a servi aux modes standard/candidat mais ne construit pas DATA_TRIAL et ne démontre pas l'autorisation de l'exécuter à distance. Aucun nouveau refus n'a été provoqué durant ce prévol. Le motif précis du refus historique et le caractère éventuellement administratif ou technique de la restriction console ne sont pas connus.

Autorisation manquante : validation explicite et traçable, par l'administrateur ou l'autorité qui contrôle cette exécution, du lancement à distance **DATA_TRIAL Debug et Release** depuis RDC-07 via KERMARIA-SRV-01 / PowerShell Direct dans la seule VM WDK, y compris la création des journaux et sorties LAB_ONLY, conformément aux contrôles en place. Une approbation de l'utilisateur ne prouve pas à elle seule la levée du refus précédent.

## Prévol effectué

Depuis RDC-07, import confidentiel du PSCredential DPAPI `KVPBuild.cred.xml` ; `Invoke-Command -ComputerName KERMARIA-SRV-01`, puis lecture via `Invoke-Command -VMId e44d8b9f-0649-47e4-be63-065f9a761631`. Côté hôte : `Get-VM`, `Get-VMSwitch`, `Get-VMNetworkAdapter -VMName`, `Get-VMFirmware`. Côté invité : `Test-Path` et `Get-FileHash` du guide ; comparaison SHA-256 des entrées fichiers de l'archive ZIP avec les fichiers extraits au moyen de `System.IO.Compression.ZipFile`, en lecture seule.

- Une première commande a échoué code 1 car `Get-VMNetworkAdapter` n'accepte pas le paramètre `-VMId` sur cet hôte ; correction du paramètre en `-VMName`, sans rapport avec un refus de sécurité. La commande corrigée et la comparaison d'archive ont chacune retourné 0.
- VM `KVP-WDK-BUILD-LAB`, UUID attendu, état Running ; un adaptateur sur `vSwitch-KVP-WDK-LAB` de type Private ; Secure Boot On.
- Archive `C:\LAB_ONLY\LAB_ONLY-source-p10-linkwired-24a9b7e-01.zip` : SHA-256 `3CB10966358841865A96074CD99404203D0019311C1E3D84A40DAC4492DBB76B`, conforme à la preuve antérieure du commit `24a9b7e`.
- Projet extrait `KermariaVpnLab.vcxproj` : SHA-256 `92DB52E1DBF03366B3D5FDC094E3DF9C49BC81AF7820EC38F2E9518FED578FD0`.
- 297 entrées fichiers de l'archive comparées aux fichiers extraits : zéro absent et zéro hash différent. Cette comparaison ne recherche pas les fichiers supplémentaires non présents dans l'archive.
- `D:\BuildEnv\SetupBuildEnv.cmd`, `D:\BuildEnv\SetupVSEnv.cmd` et le `MSBuild.exe` du guide existent. Leur exécution n'a pas été testée.
- `trial-Debug.exitcode`, `trial-Release.exitcode` et le dossier `LAB_ONLY_DATA_TRIAL` sont absents de ce run : aucun résultat DATA_TRIAL nouveau n'est attesté.

Ni signature ni installation. Aucune communication Ethernet Windows n'est prouvée par ce contrôle.
