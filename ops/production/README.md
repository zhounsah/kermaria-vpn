# Mission A — API côte à côte sur clone LAB_ONLY

Ces outils servent à qualifier une **mise à niveau** de l'API LAB_ONLY déjà provisionnée, sur une VM Windows isolée explicitement identifiée. Ils n'installent pas le VPN, ne provisionnent pas la PKI et ne créent pas un service de production. Le code actuel n'expose que l'entrée SCM `KermariaVpnControlApiLab`, sous LocalSystem, avec configuration fixe dans `%ProgramData%\KermariaVPN\DEV\ControlApi`. Il est monorganisation et LAB_ONLY : ne pas l'utiliser sur SRV-24/25 ni annoncer sa disponibilité en production.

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

## Prévol, mise à niveau et retour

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
.\Invoke-CloneApiUpgrade.ps1 @p -PreflightOnly
# Après revue du prévol et de la sauvegarde, depuis le même clone :
.\Invoke-CloneApiUpgrade.ps1 @p
```

Le prévol contrôle notamment configuration, empreintes, service, listeners TCP et santé authentifiée, sans imprimer les jetons. La mise à niveau arrête uniquement le service Kermaria, vérifie de nouveau les ports, change son chemin SCM, le démarre et vérifie l'écoute loopback, l'état API, l'empreinte de configuration et l'état des services SoftEther détectés. En cas d'échec après arrêt confirmé, le script tente de remettre l'image SCM antérieure vérifiée, redémarre ce service et vérifie la santé. Si l'arrêt initial ou le retour échoue, suspendre et inspecter l'état SCM ; aucun checkpoint ou restauration globale n'est déclenché. Si SoftEther a changé d'état, une action humaine est nécessaire : le script ne le modifie pas.

La comparaison d'état ne prouve ni le fonctionnement des tunnels SoftEther ni l'absence de toute modification externe. Vérifier séparément ces points sur le banc représentatif. La procédure ne garantit pas le retour des données de l'API après migration de schéma et ne doit pas être utilisée si la nouvelle release peut modifier de façon incompatible l'état durable ; qualifier ce cas avant exécution.

## Observations de lecture seule — 7 novembre 2026, 10:48–10:49 UTC

Le connecteur HOME.BZH indique `KERMARIA-SRV-24.home.bzh` et `KERMARIA-SRV-25.home.bzh` actifs dans AD, Windows Server 2025 Standard et VM `Running` sur SRV-01 et SRV-02 respectivement. Veeam retourne pour le nom complet de SRV-24 24 points, le dernier Full le 7 novembre à 02:41:43 +01:00 ; aucune restauration testée n'est attestée. Pour le nom complet de SRV-25, aucun point exact n'est retourné ; sa protection reste inconnue. Une recherche du nom court de SRV-24 retourne zéro : le rapprochement exact du nom complet est déterminant.

Les deux serveurs ne figurent pas parmi les hôtes retournés par la liste Zabbix accessible (11 résultats) ; aucune conclusion de disponibilité ou de supervision effective ne peut en être tirée. Les catégories d'inventaire interrogées exposent AD, VM et sauvegardes, pas l'inventaire invité des rôles, services, ports, certificats publics ou dépendances applicatives ; ils restent à relever par une voie de lecture explicitement autorisée. Une lecture ciblée des services, ports, rôles et certificats publics de `KERMARIA-SRV-24.home.bzh` par `admin_run_command` PowerShell a été tentée après cette observation : le connecteur a répondu `{"available":false,"reason":"admin_executor_rejected","http_status":502,"executor_error":"execution_failed"}` et n'a fourni aucun inventaire invité. L'étape exacte d'échec n'est pas attestée ; cette commande n'a pas été reformulée ni rejouée. SRV-25 n'a pas fait l'objet de cette commande. Aucune restauration n'a été testée et aucune modification de VM n'a été demandée.

## Vérification locale

`pwsh -NoProfile -File .\ops\production\Test-CloneProcedure.ps1` teste la syntaxe et les refus de manifeste, d'identité, de route et de port avec fichiers temporaires et doubles. Il ne touche à aucun service. Les ACL, la mutation SCM, l'état SoftEther, la santé HTTP et le retour arrière restent à qualifier nativement sur un clone désigné. Aucun GO.
