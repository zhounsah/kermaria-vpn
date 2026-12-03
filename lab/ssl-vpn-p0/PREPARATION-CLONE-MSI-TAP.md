# Préparation du client LAB et de TAP — sans exécution

Statut au 2 décembre : **BLOCKED**. Aucun transfert, raccordement, installateur, pilote ou modification de VM tant que l'aide humaine pour la généralisation SID/TPM/DPAPI n'a pas été confirmée et vérifiée. Le clone reste déconnecté et hors domaine ; la VM cliente incidente, ses journaux, sauvegardes et checkpoints sont préservés.

## Cible et paquet

- Hôte `KERMARIA-SRV-01.home.bzh`. Seul invité visé : `KVP-SSL-P0-CLIENT-CLONE`, GUID Hyper-V `371a79f4-724c-47d5-ba99-501df8ea3db9`, Windows `KVP-P0-CLONE1`. Avant action future : relire ces valeurs, l'identité de l'invité par PowerShell Direct, le jeton et la séparation des disques ; aucun accès à la VM incidente pour réaliser l'installation.
- Le commit `424cceb9` impose désormais en source LAB `ComputerName = "KVP-P0-CLONE1"`, y compris pour la maintenance ; il reste à vérifier les tables et la signature du MSI effectivement construit. Le nom Windows seul n'est pas une attestation du GUID Hyper-V.
- **Ancien MSI non retenu** : `1.0.17` run `a7e0ee26d37b4a1289c5d7469d80b9d9`, SHA-256 `3725E580BB3304055A9A133F9FEDFAC32A9E368860E92C09D9537FED4F064D3B`, provenance `86089b4a`. Sa signature était valide mais sa table comportait `Installed OR`, non conforme à « aucune autre VM ». Ne pas le transférer ni l'installer.
- L'ISO et le checkpoint ne prouvent pas la généralisation : le SID machine du clone a été observé identique à la source. HVCI a été observé inactif sur ce checkpoint ; ne pas dégrader Secure Boot, HVCI ou la vérification TLS pour l'installation.

## Transfert futur, après levée des blocages

1. Revalider sur l'opérateur l'artefact final, son manifeste de provenance, hash et signature ; chaîne `Online`, `ExcludeRoot`, EKU Code Signing, aucun indicateur d'ignorance. Revérifier les tables MSI réellement livrées et la condition clone exclusive, y compris maintenance ; refuser tout résultat ambigu ou révocation indisponible. Ne pas modifier le MSI signé.
2. Créer un répertoire neuf et protégé sur SRV-01, distinct de la source, sous `F:\KermariaVPN\VM\SSL-P0\ClientClone\staging-<operation>` ; refuser chemin existant, reparse ou ACL non conforme. Enregistrer intention et identité de l'opération sans secret. Par une session **WinRM vers SRV-01**, copier le MSI vérifié vers ce répertoire sans écraser d'objet. Relire SHA-256, Authenticode et chaîne à destination. Ne pas réutiliser le répertoire de la VM incidente.
3. Depuis SRV-01, ouvrir **PowerShell Direct par le GUID du clone**, avec son credential DPAPI propre, sans l'afficher. Après généralisation, vérifier à nouveau GUID Hyper-V, nom Windows, jeton, domaine, MAC, IP et isolement effectifs ; aucune confiance transversale SID/TPM/DPAPI ne doit rester incertaine. Le script `Invoke-P0Guest.ps1` existant cible explicitement la VM incidente et ne doit pas servir pour le clone.
4. Créer uniquement dans le clone un staging neuf protégé `C:\Kermaria-Clone-Staging\<operation>`, vérifier absence de reparse et ACL ; copier du staging hôte via la session PowerShell Direct. Comparer les hashes avant/après transfert et revalider dans l'invité la signature et la révocation. Si la chaîne interne n'est pas encore présente, le parcours de recette isolée peut importer dans le seul clone l'ancrage et les CRL publiques de base et delta authentiques, après vérification de leur provenance, empreinte, émetteur et validité ; utiliser les magasins adaptés puis exiger une chaîne `Online/ExcludeRoot` vérifiée. Le checkpoint précède les CRL de signature : ne pas supposer qu'elles sont déjà présentes. Aucune clé privée n'est copiée, aucune vérification de révocation n'est désactivée, et aucun magasin hors du clone n'est modifié. Un refus arrête l'opération et conserve les preuves.
5. Avant installation, relever sans divulguer de secrets : inventaire et hashes des profils, configuration, reçus et journaux existants ; services, versions, Secure Boot/HVCI, liste des adaptateurs et paquets pilotes. Journaliser les intentions dans le staging clone, puis effectuer le parcours MSI normal une seule fois avec journal Windows Installer neuf et sans redémarrage implicite. Ne pas deviner les propriétés d'activation : les choisir suivant le contrat final et vérifier leur effet sur le compte autorisé. Codes d'échec ou `3010` impliquent arrêt et analyse avant toute suite.

## TAP officiel et vérifications

Le paquet historique est `OpenVPN-2.7.8-I002-amd64.msi`, SHA-256 `33104DD02C48CBA172612882B1AF6276422B1B4340D4C9C84DD2AFB4B356FE9F` ; [provenance](../evidence/openvpn-windows-dev-20261106/provenance.json). Sa disponibilité actuelle n'est pas établie. Vérifier source, hash, signature OpenVPN valide et chaîne/révocation sans changer la confiance. Vérifier droits de redistribution séparément ; aucune redistribution n'est déduite de ce document.

Après sélection explicite du paquet éditeur et contrôle de ses tables de fonctionnalités, le parcours historique de qualification sélectionne uniquement `Drivers,Drivers.TAPWindows6`. Une ligne d'installation à valider pour ce MSI précis est :

```powershell
msiexec.exe /i "<staging-clone>\OpenVPN-2.7.8-I002-amd64.msi" /qn /norestart REBOOT=ReallySuppress ADDLOCAL=Drivers,Drivers.TAPWindows6 /L*v "<staging-clone>\tap-install-<operation>.log"
```

Cette ligne n'a pas été exécutée dans le clone. Avant de l'utiliser, confirmer les tables du paquet final, l'absence de pilote ou produit OpenVPN préexistant et le retour arrière du paquet. Après installation : relever l'INF, version `9.27.0.0`, signature et fournisseur, identité PnP/GUID/MAC du TAP ; vérifier qu'aucun service OpenVPN inattendu n'a été ajouté. L'existence du pilote ne prouve pas qu'une carte TAP utilisable est créée, ni qu'un trafic VPN fonctionne ; si elle manque, arrêter et examiner le parcours produit du pilote sans créer de périphérique au hasard.

## Refus et retour arrière

Les journaux, reçus, exports et artefacts d'origine restent en place. Ne rien désinstaller automatiquement si l'état antérieur ou la propriété d'un pilote/service est incertain. Pour une installation entièrement nouvelle attribuée au clone, préparer avant mutation les commandes standard de désinstallation avec les ProductCode réellement relevés, les effets prévus sur les fichiers et services, et un contrôle de leurs résultats ; ne pas supposer que MSI rollback restaure les données utilisateur ou une ACL. Après tout échec, conserver le staging et le journal détaillé, isoler le clone et constater l'état avant toute nouvelle action. Aucun checkpoint existant ne doit être effacé ou restauré.
