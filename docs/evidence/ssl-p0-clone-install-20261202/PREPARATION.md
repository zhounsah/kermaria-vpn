# Préparation clone SSL-P0 — MSI strict et pilote

Statut : **BLOCKED, aucune action VM ou staging exécutée**. La validation humaine de la généralisation SID/TPM/DPAPI est en attente. L'indicateur `-HumanIdentityConfirmed` constitue une attestation explicite de l'opérateur, pas une preuve cryptographique de l'indépendance TPM/DPAPI. La personne habilitée doit déterminer le nouveau hash du SID machine, confirmer qu'il diffère de la source et attester l'absence de confiance transversale avant toute exécution. Le simple renommage ne généralise pas Windows.

Au relevé Hyper-V du 2 décembre à 23:45:32 UTC, le clone est `Running` et son unique carte n'est raccordée à aucun switch ; la VM source et le checkpoint propre restent présents. Cette lecture ne constate pas l'identité de l'invité ni une éventuelle généralisation : [preuve](clone-isolated-20261202T234532Z.json).

Le candidat historique de cette préparation est `Releases/Client/1.0.17/LAB_ONLY/run-fde2f19596cb4bb88cf61af5045e1cce/Kermaria-VPN-Client-1.0.17-win-x64-LAB_ONLY.msi`, SHA-256 `2BB4F3E05B295023343C0E0EA2BB859778A8D9CC36BE26002679552BAF513CB6`, signataire `77931DA59EA5084AA8538C084B816C2CBFEEA034`, ProductCode `{C8C9B14F-A6A1-4D19-BEF0-63910750AB6F}`, source `7a77a757eded55e27dfc8412449c6e7ca507c864`. L'ancien run `a7e0…` n'est pas retenu. LEAD-SSL a répété le 3 décembre la comparaison statique par `python -B lab/ssl-vpn-p0/Test-P0LabMsiPayload.py .codex/builds/ssl-vpn-lab/run-fde2f19596cb4bb88cf61af5045e1cce-output` : 1 118 IDs, chemins et empreintes concordent avec le manifeste et les fichiers déjà extraits ([résultat conservé](../ssl-vpn-final-20261202/msi-client-1017-strict-file-map.json), [provenance](../ssl-vpn-final-20261202/msi-client-1017-strict-provenance.json)). Le superviseur n'a pas exécuté cette vérification. Les scripts ci-dessous prévoient une comparaison après installation ; celle-ci n'a pas eu lieu. Le manifeste local est épinglé par hash comme donnée de vérification ; il ne remplace ni la signature du MSI ni la preuve d'extraction.

Le candidat ultérieur 1.0.19 et son parcours distinct sont documentés dans [le suivi](../ssl-vpn-final-20261202/SUIVI.md) et les scripts `Clone19*.ps1` du commit `7e86eb0c`. Ils conservent les gardes d'identité et refusent la maintenance et la mise à niveau ; aucun staging ou installation n'a été exécuté. L'attestation humaine reste en attente.

## Scripts et préparation

- `lab/ssl-vpn-p0/CloneReadOnlyArtifacts.ps1` : vérification locale uniquement du MSI, chaîne Windows `Online/ExcludeRoot`, EKU, hash, signataire, condition Windows `KVP-P0-CLONE1`, marqueur LAB et séquence de maintenance. L'option `-TapMsi` a vérifié le paquet local `C:\Users\zhounsah\Documents\Dev\Kermaria VPN\.codex\builds\ssl-p0-20261202-evidence\OpenVPN-2.7.8-I002-amd64.msi` : hash `33104DD02C48CBA172612882B1AF6276422B1B4340D4C9C84DD2AFB4B356FE9F`, signature OpenVPN valide, chaîne et fonctionnalités `Drivers`/`Drivers.TAPWindows6`. [Relevé local](local-tap-artifact-preflight-20261202.json). Le pilote n'est pas installé par ce contrôle ; ses droits de redistribution restent à établir.
- `CloneStageStrictMsi.ps1` : après confirmation humaine explicite et fourniture du **nouveau** hash de SID, contrôle local, lecture du credential DPAPI protégé sans le mettre en clair, WinRM vers SRV-01 puis PowerShell Direct exclusivement par GUID `371a79f4-724c-47d5-ba99-501df8ea3db9`. Vérifie nom Windows, hors domaine, jeton admin, SID distinct de la source, Secure Boot/TPM, disque indépendant, unique switch P0 privé attendu et absence de membres étrangers. Refuse produit ou données Kermaria préexistants. Crée un staging clone unique, journalise et vérifie hash/signature/tables à chaque destination ; aucune modification d'ACL de tiers.
- `CloneInstallStrictMsi.ps1` : exige à nouveau confirmation, SID, credential et reçu de staging concordants. Relit identité, isolation, patrimoine, signature et condition ; verrouille le MSI pendant le contrôle final et `msiexec`. Ne fournit pas `KERMARIA_ENABLE_CLIENT_ACCESS=1` : l'autorisation d'accès ou le démarrage effectif ne sont pas présumés. Journal invité neuf, MSI log neuf, vérification des 1 118 fichiers, produit et cinq services attendus. Tout résultat non confirmé reste bloqué ; délai installateur de dix minutes, sans tuer le processus ni lancer un second essai.
- `CloneHostProbe.ps1`, `CloneGuestProbe.ps1`, `CloneGuestInstall.ps1` et `CloneGuards.ps1` sont les briques partagées des deux opérations. `CloneGuardTests.ps1` exerce les refus sur doubles et vérifie qu'une confirmation absente ou le SID source échoue avant ouverture d'une session distante.

Exemple de séquence **à ne pas exécuter tant que la confirmation humaine manque** :

```powershell
$sid = '<SHA-256 DU SID MACHINE CLONE CONFIRMÉ PAR LA PERSONNE HABILITÉE>'
$credentialPath = '<CHEMIN CLIXML DPAPI PROTÉGÉ DU COMPTE CLONE>'
$operation = [guid]::NewGuid().ToString('N')
.\lab\ssl-vpn-p0\CloneStageStrictMsi.ps1 -HumanIdentityConfirmed -ExpectedSidSha256 $sid -Operation $operation -CredentialPath $credentialPath
# Examiner le reçu et les journaux avant la deuxième étape ; ne jamais rejouer une opération incertaine.
.\lab\ssl-vpn-p0\CloneInstallStrictMsi.ps1 -HumanIdentityConfirmed -ExpectedSidSha256 $sid -Operation $operation -CredentialPath $credentialPath
```

Les scripts exigent une carte Hyper-V unique raccordée au switch privé `KVP-SSL-P0-TRANSPORT` GUID `36845542-86df-429a-bedf-792474872bfa`, sans membre étranger à la liste P0. Le clone actuellement déconnecté sera donc refusé : aucun script ne le raccorde. Toute modification de réseau après validation relève d'une opération distincte, contrôlée et explicitement autorisée.

## Refus et rollback

Les scripts n'effacent ni staging, ni journaux, ni données, ni checkpoints. Un nom, GUID, SID, signature, révocation, chemin, ACL, switch, TPM, Secure Boot, journal ou patrimoine inconnu provoque un refus. Le produit doit être absent avant le transfert et avant installation ; les scripts ne s'appliquent pas à une mise à niveau ou à une installation préexistante.

Avant `msiexec`, les valeurs `DisableRollback` présentes dans les clés inspectées doivent être nulles ; cette lecture ne garantit pas à elle seule tous les effets du rollback Windows Installer. L'installateur conserve son rollback transactionnel normal. En cas d'échec, `3010`, délai dépassé, divergence ou perte de réponse : conserver les journaux, confirmer si `msiexec` tourne encore et l'état réel du produit ; ne pas relancer, effacer ou désinstaller automatiquement. Une désinstallation standard ciblée avec le ProductCode exact n'est envisageable qu'après preuve de propriété, inventaire de l'état et accord sur ses effets ; elle ne garantit pas la restitution des données ou ACL étrangères.

## TAP 9.27 — contrat éditeur bloquant

Le 3 décembre, le MSI éditeur `OpenVPN-2.7.8-I002-amd64.msi` retrouvé sous la racine officielle a été relu localement : SHA-256 `33104DD02C48CBA172612882B1AF6276422B1B4340D4C9C84DD2AFB4B356FE9F`, Authenticode `Valid`, signataire OpenVPN `32BF9F103192726DAA416FEF348066E5F2D831CF` et chaîne Windows `Online/ExcludeRoot` acceptée. Les propriétés `tap0901_Version=9.27.0` et les fonctionnalités `Drivers` et `Drivers.TAPWindows6` sont présentes. Cette vérification ne prouve ni installation native ni droits de redistribution.

L'inspection des tables rend cependant le contrat d'installation et de retour arrière **incomplet** : la propriété MSI `DISABLEROLLBACK` vaut `yes` ; la table `Condition` contient `Drivers.OvpnDco`, niveau `1`, condition `WIN102004` ; les actions `ConfigureOpenVPNService`, `PublishActiveSetup` et `SetACL` restent planifiées avec respectivement `NOT Installed OR REINSTALL`, une condition vide et `NOT Installed`. Ces observations ne démontrent pas à elles seules quels effets ces actions produiraient sur le clone, ni que `ADDLOCAL` neutralise toutes les autres fonctionnalités. Elles ne permettent donc pas d'affirmer que seul TAP sera modifié ou que le rollback protège l'état préexistant.

`CloneTapContract.ps1` est un **contrôle local qui refuse** ce paquet avec le code `2` : il ne le transfère pas et ne lance pas Windows Installer. `CloneTapGuards.ps1` et `CloneTapGuardTests.ps1` préparent et testent sur doubles les refus GUID/SID/switch/TPM/Secure Boot, client 1.0.17 et absence de patrimoine OpenVPN/TAP. Ces gardes ne sont raccordées à aucun transfert ni installateur : aucune voie d'installation n'est livrée tant que le contrat éditeur et le retour arrière ne sont pas établis. La commande de sélection `ADDLOCAL` envisagée dans l'ancienne préparation ne constitue pas une autorisation d'installation.

Commande de contrôle **locale uniquement**, sans VM ni mutation du MSI :

```powershell
.\lab\ssl-vpn-p0\CloneTapContract.ps1 -TapMsi 'C:\Users\zhounsah\Documents\Dev\Kermaria VPN\.codex\builds\ssl-p0-20261202-evidence\OpenVPN-2.7.8-I002-amd64.msi'
```

Résultat constaté : `BLOCKED`, code `2`. Résoudre la sémantique du rollback, des conditions de fonctionnalités et des actions éditeur sur un support isolé et vérifiable avant de concevoir une opération de transfert ou d'installation ; ne modifier ni confiance, ni product codes, ni ACL de tiers pour forcer le résultat.

## Validation de cette préparation

La lecture locale du MSI retenu a confirmé le hash, la signature `Valid`, la chaîne `Online/ExcludeRoot`, les tables et le manifeste de 1 118 fichiers. `CloneGuardTests.ps1` passe ses fixtures d'identité/réseau/confirmation et aucune session distante n'a été ouverte. Les scripts WinRM, PowerShell Direct, transfert, installation et rollback n'ont pas été exécutés ni qualifiés sur une VM. Aucun mot de passe, clé privée ou contenu du coffre n'est stocké dans ces preuves.
