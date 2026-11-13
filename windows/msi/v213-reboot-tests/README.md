# V2-13 — paquets MSI de redémarrage LAB_ONLY

Sources WiX de deux produits de test indépendants ; ils ne sont pas des MSI Kermaria VPN ni des preuves d'installation ou de réconciliation produit. `ScheduleReboot` demande un redémarrage en fin d'installation. Le résultat dépend de la commande Windows Installer et de l'environnement. Aucune valeur de sortie n'est simulée.

Construire avec WiX v4 déjà installé, dans un répertoire de sortie neuf :

```powershell
./build.ps1 -WixExe 'C:\chemin\vers\wix.exe' -OutputDirectory 'C:\chemin\sortie-v213-neuve'
```

Après coordination avec le responsable principal, uniquement sur la nouvelle VM Windows 11 vierge isolée explicitement désignée, conserver les hash, le journal MSI détaillé et un témoin durable de l'identité native de boot avant le lancement. Scénario 3010 candidat : `msiexec.exe /i <reboot-3010.msi> /qn /norestart /L*v <journal-3010.log>` ; capturer le code du processus et constater qu'aucun boot n'a encore eu lieu. Le redémarrage contrôlé puis les contrôles après boot doivent être réalisés séparément.

Scénario 1641 candidat : `msiexec.exe /i <reboot-1641.msi> /qn /L*v <journal-1641.log>` ; **cette commande peut redémarrer immédiatement la VM**. Le journal et le témoin de boot doivent être persistés avant lancement ; le retour du processus peut être perdu. Après redémarrage, relever l'identité du nouveau boot, les événements Windows Installer, l'inventaire et les journaux. Ne pas déduire 1641 d'un boot seul : si le code n'est pas capturé, l'issue du lancement reste ambiguë jusqu'à preuve native indépendante adéquate.

Le lanceur ci-dessous journalise et synchronise `before.json` avant création de `msiexec` ; il écrit `exit.json` uniquement s'il observe réellement le retour. Il exige PowerShell 7, un nom de machine exact, Hyper-V, aucune interface réseau active et un répertoire de preuve existant et neuf. Protéger ce répertoire par ACL administrateur/SYSTEM et conserver ses fichiers hors de la VM après l'essai.

```powershell
$env:KVPN_V213_NATIVE = 'LAB_ONLY'
./Invoke-NativeFixture.ps1 -Scenario 1641 -ExpectedMachineName '<NOM-VM>' -EvidenceDirectory '<DOSSIER-NEUF>' -MsiPath '<MSI-1641>' -ExpectedMsiSha256 '<SHA256>'
# Après le redémarrage, dans une session administrateur sur la même VM :
$env:KVPN_V213_NATIVE = 'LAB_ONLY'
./Invoke-NativeFixture.ps1 -Scenario observe -ExpectedMachineName '<NOM-VM>' -EvidenceDirectory '<DOSSIER-NEUF>'
```

Pour le scénario 3010, utiliser `-Scenario 3010`, le MSI correspondant et un autre dossier neuf ; le lanceur ajoute `/norestart`. Procéder au boot contrôlé après capture du code, puis utiliser `observe`. `after.json` constate uniquement le changement d'identité native de boot ; il ne prouve ni 1641 ni l'installation complète.

Le pipeline réel emploie `/norestart` (équivalent `REBOOT=ReallySuppress`) : un test séparé sans cet argument ne prouve pas une initiation de reboot par le pipeline. Ces scénarios ne sont pas une qualification V2-13 de bout en bout ; celle-ci exige en outre les vérifications produit, signature et profil et la réconciliation automatique après boot.

## Reprise du produit actif après 3010

Le service raccorde la réconciliation à sa boucle de résultat existante. L'ordre historique signé et le relais doivent rester liés au journal anti-rejeu. L'identité du boot doit être différente du témoin préalable ; le code MSI reste 3010 dans le journal. Les contrôles requièrent le MSI signé et son digest signé, l'inventaire Windows Installer et la version, les signatures et versions des trois exécutables, la santé SCM et l'empreinte du profil avant tout résultat `installed`. L'identité mTLS et les clés de configuration existantes restent nécessaires au chemin de service. Si un contrôle manque, l'état reste en attente.

Une fois un vrai 3010 du produit actif observé et après coordination sur la VM autorisée, un administrateur local peut enregistrer explicitement la demande avec l'exécutable du service installé :

```powershell
& '<chemin-installé>\updater\Kermaria.Update.Service.exe' --request-reboot-active
```

Cette commande écrit seulement la demande protégée. Le service vérifie à nouveau la transaction et le paquet ; il écrit ensuite un marqueur de tentative avant de lancer `shutdown.exe /r /t 0` sans `/f`. Une tentative déjà journalisée ne sera pas répétée automatiquement, même si le lancement a échoué ou a été interrompu. Aucun reboot n'est lancé par un ordre signé seul. Après le boot B, le service reprend les contrôles et le reporting idempotent. Le statut `launching` n'est jamais promu en réussite par le seul changement de boot.

Les deux MSI de ce dossier servent à caractériser Windows Installer ; leurs UpgradeCode et contenu ne satisfont pas l'inventaire du produit actif. Ne pas attribuer les résultats de ces fixtures à ce pipeline.

## Hook de build du vrai client actif

`Build-SignedClient.ps1` accepte `-QualificationRebootLabOnly` et `-QualificationRebootAction ScheduleReboot|ForceReboot`. La sortie est neuve et le nom ainsi que le manifeste portent `LAB_ONLY`. L'option est refusée avec `-DeploymentScope PREPRODUCTION_CANDIDATE`. Sans cette option, le build normal n'ajoute aucune action de redémarrage. Exemple de paramètres à joindre à la commande habituelle pour le vrai client :

```powershell
# B 0.3.1 : scénario en fin d'installation
-ProductVersion 0.3.1 -QualificationRebootLabOnly -QualificationRebootAction ScheduleReboot
# C 0.3.2 : suspension possible pendant l'installation, VM dédiée
-ProductVersion 0.3.2 -QualificationRebootLabOnly -QualificationRebootAction ForceReboot
```

Le build appelle la commande suivante pour générer une copie locale du WXS :

```powershell
& '<repo>\windows\msi\v213-reboot-tests\New-ClientQualificationWxs.ps1' `
  -OriginalPackagePath '<repo>\windows\msi\active-l3\Package.wxs' `
  -OutputPath '<sortie-neuve>\Package.Qualification.wxs'
```

Le build utilise ensuite cette copie et le fragment sélectionné, conserve `ActiveWizard.wxs`, le vrai `Payload.wxs`, les extensions, les composants et le vrai UpgradeCode, puis signe le MSI et inscrit ses empreintes dans le manifeste. Ne pas publier la variante de qualification comme paquet de production.

Le fragment `ScheduleReboot` agit après `InstallFinalize`. Avec `/norestart`, Windows Installer peut rendre 3010 ; sans cet argument, il peut initier le boot et rendre 1641 si le retour est effectivement capturé. Le fragment `ForceReboot` est avant `InstallFinalize`, après `InstallExecute`, sous condition `NOT AFTERREBOOT`. Windows Installer peut alors suspendre l'installation et rendre **1604**, qui n'est ni 1641 ni une installation terminée. Le code updater conserve 1604 en attente d'une revue ; il n'envoie ni succès ni échec terminal. Ces résultats doivent être observés, pas supposés. La compilation des deux fragments a été contrôlée sur le vrai squelette `active-l3/Package.wxs` avec un payload synthétique et une condition interdisant l'installation ; elle ne prouve aucun comportement MSI natif.

## Essai natif déconnecté du vrai MSI client

Après GO et coordination, le lanceur [Invoke-ClientMsiOffline.ps1](Invoke-ClientMsiOffline.ps1) accepte PowerShell 5.1+, vérifie la cible Hyper-V et l'absence d'interface réseau active, le hash et la signature Authenticode du MSI, l'UpgradeCode et la version du vrai client. Il écrit `before.json` avec boot, identité du produit MSI et état réel du produit, des services, des exécutables signés et du profil avant de créer `msiexec`. Le code observé seul est écrit dans `exit.json`. Après redémarrage, `-Scenario observe` écrit `after.json` avec nouveau boot, inventaire, versions/signatures, services, hash de profil et contrôles comparatifs ; aucun `installed` ni accusé updater n'est produit. Si `exit.json` manque, le code reste inconnu. Le témoin et son répertoire doivent être protégés par une ACL administrateur/SYSTEM, dans un dossier neuf conservé.

Exemple 3010, après préparation et GO, avec les valeurs réelles vérifiées :

```powershell
$env:KVPN_V213_NATIVE='LAB_ONLY'
./Invoke-ClientMsiOffline.ps1 -Scenario 3010 -ExpectedMachineName 'KVP-V213-C1' `
  -QualificationVmId '<GUID-VM>' -EvidenceDirectory '<DOSSIER-NEUF>' `
  -MsiPath '<MSI-B-SIGNÉ>' -ExpectedMsiSha256 '<SHA256-MSI>' `
  -CodeSignerSha256 '<SHA256-CERTIFICAT-SIGNATAIRE>' -ExpectedVersion 0.3.1
# Après redémarrage contrôlé de la VM et nouvelle session :
$env:KVPN_V213_NATIVE='LAB_ONLY'
./Invoke-ClientMsiOffline.ps1 -Scenario observe -ExpectedMachineName 'KVP-V213-C1' `
  -QualificationVmId '<GUID-VM>' -EvidenceDirectory '<MÊME-DOSSIER>'
```

Pour 1641 ou `ForceReboot`, utiliser `-Scenario 1641 -ConfirmImmediateReboot` ainsi que `-PolicyPayloadPath`, `-PolicySignaturePath` et `-PolicySignerSha256`. [New-Offline1641Policy.ps1](New-Offline1641Policy.ps1) prépare une politique CMS détachée LAB_ONLY liée au GUID Hyper-V, au nom d'invité, au hash du MSI et à sa version pour une fenêtre courte. Le lanceur vérifie la signature et l'empreinte explicite du certificat local, sans valider une chaîne de CA : ce mécanisme de qualification hors ligne ne prouve aucune PKI ni autorisation du pipeline updater. Un signataire de code dont la chaîne Authenticode n'est pas vérifiable hors ligne provoque le refus de l'essai, sans désactivation des vérifications.

Le tuple natif est `(before.vmId, before.bootId, before.productCode, before.productVersion, before.msiSha256, before.observation, exit.exitCode si capturé, after.afterBootId, after.observation, after.checks)`. Le script hors ligne ne se substitue pas à la réconciliation automatique du service : celle-ci dépend encore de sa configuration et de son chemin d'identité/résultat. Une observation manuelle ne démontre pas cet enchaînement.

## Autorisation ciblée pour l'essai 1641 du vrai client

Le helper actif emploie toujours `/norestart`, sauf si les deux fichiers suivants existent dans `ActiveUpdate\ApplyLab`, sous ACL vérifiées par `ProtectedDirectory`, et si leur contenu est valide. Un seul fichier, une signature refusée ou une preuve absente arrête le lancement ; l'absence des deux conserve le comportement normal. Cette exception s'applique uniquement au chemin actif avec catalogue en ligne, jamais aux autres installations.

`reboot-qualification-config.v1.json` est un opt-in local explicite :

```json
{"schema":"kermaria-reboot-qualification-config-v1","scope":"LAB_ONLY","qualificationVmId":"<GUID-HYPER-V>"}
```

`reboot-qualification-policy.v1.json` est une enveloppe `{"payload":"<base64>","signature":"<base64>"}`. Le `payload` est le JSON UTF-8 ci-dessous, signé avec la clé P-256 de métadonnées configurée pour ce client, ECDSA/SHA-256 au format IEEE P1363 64 octets. Le hash est celui du **MSI client signé final** ; les autres valeurs doivent être celles de l'ordre réservé. L'intervalle autorisé ne peut dépasser deux heures et doit couvrir le lancement.

```json
{"schema":"kermaria-reboot-qualification-v1","scope":"LAB_ONLY","clientId":"<CLIENT>","deploymentId":"<GUID-ORDRE>","sequence":1,"packageSha256":"<SHA256-MSI>","qualificationVmId":"<GUID-HYPER-V>","scenario":"1641","notBefore":"<UTC>","expiresAt":"<UTC>"}
```

Le helper compare le GUID signé, le GUID configuré et `HKLM\SOFTWARE\Microsoft\Virtual Machine\Guest\Parameters\VirtualMachineId`, puis vérifie que les informations BIOS indiquent une VM Microsoft. Si l'identité invitée est absente, il refuse. Cette identité locale n'est pas une attestation matérielle ; le responsable doit vérifier indépendamment le GUID de la VM autorisée et son isolation depuis l'hôte. La disponibilité du champ Hyper-V est à vérifier sur la VM neuve ; ne pas le fabriquer dans le registre pour contourner le refus.

Le témoin de boot et le journal `launching` sont écrits avant l'autorisation ; un marqueur de tentative lié au hash de la politique est synchronisé avant création de `msiexec`. L'ordre, son catalogue et la maintenance sont revalidés juste avant l'autorisation. Si le boot coupe le processus avant l'écriture du retour, le journal reste `launching` et aucune réussite n'est déduite. Le témoin, la politique et le marqueur sont conservés dans l'archive avec la transaction après accusé.
