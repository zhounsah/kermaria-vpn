# Mission A — API côte à côte sur clone LAB_ONLY

Ces outils fournissent un prévol en lecture seule de l'API LAB_ONLY déjà provisionnée sur une VM Windows isolée explicitement identifiée. Ils ne déploient ni ne démarrent de service. Le code actuel n'expose que l'entrée SCM `KermariaVpnControlApiLab`, sous LocalSystem, avec configuration fixe dans `%ProgramData%\KermariaVPN\DEV\ControlApi`. Il est monorganisation et LAB_ONLY : aucun paquet n'est déclaré déployable en production, y compris sur SRV-24/25. Un mode produit, la PKI et l'audit de production, puis les GO exigés restent à établir.

## Avant exécution sur un clone autorisé

1. Vérifier indépendamment l'identité de la VM et sa topologie privée, y compris absence d'accès aux réseaux de production. Le nom `KVP-*`, le MachineGuid, l'absence de domaine et de route par défaut sont des garde-fous supplémentaires, pas une preuve d'isolation : un clone peut conserver des identifiants d'origine. Aucune identité de clone ni topologie n'est présélectionnée ici.
2. Disposer d'un service `KermariaVpnControlApiLab` existant, `Running`, `Manual`, LocalSystem, avec une image absolue `"...\Kermaria.ControlApi.exe" --service-lab` sous `C:\LAB_ONLY\KermariaVPN\RC2Admin\releases`. Configuration et audit doivent être déjà provisionnés conformément à `server/control-api/SERVICE_WINDOWS_LAB.md` ; le service est distinct de SoftEther. Le script refuse la création ou le remplacement d'un autre service.
3. Vérifier les services et ports SoftEther réellement présents, les sauvegardes, les droits, l'espace et les dépendances. L'outil ne trouve que les services dont le nom ou l'affichage correspond à `SoftEther`, `vpnserver` ou `vpnbridge` ; une absence de résultat ne prouve pas l'absence de SoftEther. Il contrôle les conflits TCP 5088 et 5443 uniquement. Le listener machine doit rester désactivé (`machine: null`).
4. Avant changement, sauvegarder par une voie autorisée les binaires précédents, la configuration et les journaux, en préservant ACL et confidentialité. Vérifier les empreintes et la possibilité de lecture/restauration par les seules identités autorisées. Conserver la release précédente en place ; fournir au script une copie protégée de `service.json` identique à l'original. Ne pas publier son contenu. Ne jamais restaurer les journaux, inventaires ou compteurs anti-rejeu par simple copie : une procédure de réconciliation est nécessaire.
5. Disposer d'une nouvelle release complète et d'un manifeste de l'ancienne release, dans des répertoires distincts protégés sous la racine ci-dessus. Le contenu du nouveau `wwwroot` doit être celui explicitement autorisé pour ce clone ; aucun transfert n'est effectué par ces scripts. S'assurer de l'origine des binaires, de leurs signatures et de l'approbation des empreintes par un canal indépendant : un manifeste calculé depuis un paquet non fiable ne prouve pas son authenticité.

## Empreintes du paquet

Sur le poste de préparation, construire si nécessaire la publication API win-x64 existante selon les procédures du projet, puis créer un manifeste hors du répertoire publié. Cette commande lit le paquet et écrit uniquement le manifeste :

```powershell
.\ops\production\New-CloneManifest.ps1 -PackageDirectory 'C:\chemin\api' -ManifestPath 'C:\chemin\api.manifest.json'
```

Consigner l'empreinte SHA-256 affichée dans un canal de revue indépendant. Établir de même un manifeste de l'ancienne release **avant toute intervention**, puis vérifier qu'il représente bien la sauvegarde. Une modification, un fichier supplémentaire ou un reparse point entraîne un refus. Le manifeste ne contient pas de secrets.

## Prévol en lecture seule

Depuis une session administrateur **locale au clone**, préparer les valeurs exactes ci-dessous sans jeton en argument ; `ConfigBackup` reste un fichier confidentiel sous ACL SYSTEM/Administrateurs. L'outil exige que les répertoires de release, leurs fichiers, la configuration et sa sauvegarde ainsi que leurs ancêtres passent ses contrôles de propriétaire et d'ACL. Ces contrôles volontairement stricts peuvent refuser une configuration Windows légitime ; examiner les ACL et adapter la procédure par une modification revue, sans les affaiblir à chaud.

```powershell
$p = @{
  CloneName = 'KVP-NOM-DU-CLONE'
  CloneMachineGuid = '00000000-0000-0000-0000-000000000000' # remplacer par la valeur vérifiée localement
  OldDirectory = 'C:\LAB_ONLY\KermariaVPN\RC2Admin\releases\ancienne\api'
  OldManifest = 'C:\chemin-protege\ancienne.manifest.json'
  OldManifestSha256 = '<SHA256-APPROUVE>'
  NewDirectory = 'C:\LAB_ONLY\KermariaVPN\RC2Admin\releases\nouvelle\api'
  NewManifest = 'C:\chemin-protege\nouvelle.manifest.json'
  NewManifestSha256 = '<SHA256-APPROUVE>'
  ConfigBackup = 'C:\chemin-protege\service.json'
}
.\Test-CloneReadiness.ps1 @p
```

Le prévol contrôle notamment configuration, empreintes, service et listeners TCP, sans imprimer les jetons. Il compte les services SoftEther détectés par nom ; il ne lance aucune requête API et ne vérifie donc pas sa santé fonctionnelle. Il ne change ni service ni configuration et ne réalise aucun retour arrière.

La détection par nom ne prouve ni le fonctionnement des tunnels SoftEther ni l'absence d'autres services concernés. Vérifier séparément ces points sur le banc représentatif. Une future procédure de déploiement et de retour arrière devra traiter la compatibilité des données persistantes et la réconciliation anti-rejeu avant toute utilisation.

## Relevés de lecture seule — 7 novembre 2026, 11:30–11:33 UTC

`gateway_capabilities` rend `admin_enabled`, avec `admin_command`, inventaire et Veeam disponibles. `inventory_query(asset_details)` corrèle les objets AD Windows Server 2025 Standard et les VM Hyper-V `Running` : SRV-24, ID `237da32d-1183-43a3-a6f6-3d7c4e6a5131` sur SRV-01 ; SRV-25, ID `192fd9c4-9c6f-491f-8fc9-43d152da922c` sur SRV-02. Ces lectures ne prouvent pas l'état des services invités.

Les deux serveurs ne figurent pas parmi les hôtes retournés par la liste Zabbix accessible (11 résultats) ; aucune conclusion de disponibilité ou de supervision effective ne peut en être tirée. Une première lecture groupée des services, ports, rôles et certificats publics de `KERMARIA-SRV-24.home.bzh` par `admin_run_command` PowerShell a retourné `{"available":false,"reason":"admin_executor_rejected","http_status":502,"executor_error":"execution_failed"}` sans inventaire invité. L'étape d'échec n'est pas attestée. Cette commande groupée n'a pas été relancée ; les diagnostics ciblés suivants concernent le même trajet d'exécution.

`admin_run_command` sur `KERMARIA-SRV-24.home.bzh`, shell `powershell`, commande `Get-CimInstance Win32_OperatingSystem | Select-Object CSName,Caption,Version | ConvertTo-Json -Compress`, rend `available:false`, `reason:admin_executor_rejected`, HTTP `502`, `executor_error:execution_failed`, sans code de sortie ni stderr invité. La lecture `hostname` rend le même résultat avec cible FQDN puis nom court. La même première commande sur SRV-25 rend `exit_code:0` et Windows Server 2025 Standard `10.0.26100`. Depuis SRV-25, `Test-WSMan -ComputerName KERMARIA-SRV-24.home.bzh` rend `exit_code:0`, pile WSMan 3.0. Le chemin d'exécution vers SRV-24 échoue ; ces données ne localisent pas la panne entre transport propre à l'exécuteur, session, droits ou erreur distante. Elles ne comportent aucun refus explicite 401/403 ou `blocked by policy`. Ne pas utiliser un autre canal d'administration pour contourner un éventuel refus futur.

Sur SRV-25, les lectures invitées `Get-CimInstance Win32_Service`, `Get-NetTCPConnection -State Listen`, `Get-NetUDPEndpoint`, `Get-WindowsFeature` et `Cert:\LocalMachine\My` rendent `exit_code:0`. `IKEEXT` est Running/Auto et `RemoteAccess` Stopped/Disabled. AnyDeskMSI, tvnserver et Zabbix Agent 2 sont Running/Auto ; leurs processus écoutent respectivement TCP 7070, 5800/5900 et 10050. UDP 500/4500 sont présents, sans preuve de tunnel actif. Trois certificats publics de sujet `CN=KERMARIA-SRV-25.home.bzh` sont visibles dans LocalMachine/My, dont deux avec EKU Server Authentication et trois avec EKU Client Authentication ; la seule présence de ces EKU ne prouve ni leur chaîne, ni leur révocation, ni leur adéquation à Kermaria. Aucun service nommé SoftEther ou Kermaria n'a été trouvé par le filtre employé ; l'état réel de SoftEther reste à corroborer. L'inventaire invité de SRV-24 reste ouvert.

`veeam_vm_backup_summary` et l'inventaire corrélé trouvent 24 points exacts pour `KERMARIA-SRV-24.home.bzh`, dernier Full du 7 novembre à 02:41:43 +01:00, ID `c6e43b08-2102-445d-a82e-7cbc5f1c144d`, backup `a5ddd55a-7260-4215-9384-1cc03117eac0`. `veeam_job_states` voit le job `KERMARIA-SRV-24`, ID `e398fda4-730b-4e67-b672-43b65a545f80`, dernier résultat `Success` le 7 novembre. Le point expose `StartEntireVmRestoreHyperV`, `StartHvVMInstantRecovery` et `StartFlrRestore` comme opérations permises par l'API ; aucune n'a été lancée ou testée ici. Le dépôt associé est `isOnline:true`. Pour `KERMARIA-SRV-25.home.bzh` **et** `KERMARIA-SRV-25`, le résumé exact retourne zéro point ; aucun objet ni état de job homonyme ne ressort des listes Veeam accessibles. Cela ne démontre pas l'absence de toute protection sous un autre nom ou produit. `veeam_restore_sessions` retourne une liste vide ; restauration testée non vérifiée pour les deux VM. `veeam_jobs(limit:50/100)` retourne `INVALID_ARGUMENT` : les conclusions sur les jobs reposent sur `veeam_backups` et `veeam_job_states`.

La préparation d'une pose côte à côte reste limitée au clone isolé : vérifier sa topologie, son identité propre, les ports et services réellement présents, les sauvegardes lisibles et un essai de restauration, puis les empreintes et ACL par `Test-CloneReadiness.ps1`. Les modes API/client intégrés restent `LAB_ONLY` avec adresses privées fixes. Le prévol ne constitue pas une autorisation de démarrer ce service sur SRV-24/25. Les prérequis de mode produit, PKI, audit et GO 1–3 restent ouverts. Aucune VM de production ni SoftEther n'a été modifiée.

## Vérification locale

`pwsh -NoProfile -File .\ops\production\Test-CloneProcedure.ps1` teste la syntaxe et les refus de manifeste, d'identité, de route et de port avec fichiers temporaires et doubles. Il ne touche à aucun service. Le prévol lui-même, les ACL, l'état SoftEther, la santé HTTP et un futur retour arrière restent à qualifier nativement sur un clone désigné. Aucun GO.
