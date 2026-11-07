# MSI client Kermaria VPN — prototype LAB_ONLY

La version produit visée est **`v0.1.0-rc.2`**. La valeur numérique **`0.1.2`** est le `ProductVersion` Windows Installer utilisé pour les règles de mise à niveau. Le fichier `Kermaria-VPN-LAB-v0.1.0-rc.2-MSI-0.1.2.msi` et son manifeste portent ces deux identifiants. Il s'agit d'un candidat non qualifié : la recette et le cycle d'installation des mises à jour restent à terminer avant toute livraison RC2.

Ce paquet MSI x64 construit avec WiX 5 installe le WPF, la CLI, l'agent SCM et le service indépendant `KermariaVpnUpdate`. Il ne contient aucun pilote ni identité et n'installe aucun miniport. Les deux services sont manuels et ne sont pas démarrés par le MSI. L'agent utilise `--service-lab-pilot` ; le service update utilise `--service` et se borne actuellement à consulter et vérifier un paquet signé sans lancer d'installation. L'import du manifeste machine v2, des identités, de la configuration update et des autorisations reste une opération distincte. Les données sous `%ProgramData%\KermariaVpnLab` et `%ProgramData%\KermariaVPN\Update` ne font pas partie des composants MSI et sont conservées.

## Portée et contrôles

Le prévol exécuté par Windows Installer refuse les machines dont le nom ne commence pas par `KVP-`, les hôtes explicitement interdits, l'absence d'hyperviseur, un nombre de pilotes réseau nommés Kermaria différent de un, une version PnP autre que `0.0.1.4`, ou un périphérique absent ou en erreur. Ces contrôles sont des garde-fous, pas une preuve qu'une VM est autorisée ni que le binaire pilote est le DATA_TRIAL attendu : vérifier le paquet, son empreinte et l'isolement de la VM avant tout essai. Les erreurs WMI et les états ambigus refusent l'installation. Le contrôle est aussi exécuté pour une réparation et une mise à niveau. Le retrait vérifie le service mais reste possible si le miniport manque.

Si l'un des deux services existe déjà, le prévol exige qu'il soit arrêté, qu'il pointe exactement vers l'exécutable de ce MSI et que son marqueur HKLM soit présent. Une installation historique est donc refusée ; aucun mécanisme de migration ou de sauvegarde automatique n'est fourni. Les deux services doivent être arrêtés, et la session de l'agent ainsi que la libération du miniport vérifiées avant réparation, mise à niveau ou désinstallation. Un état SCM arrêté ne démontre pas la libération de toutes les ressources noyau. Aucun cycle en présence d'une session VPN active n'est qualifié.

Le MSI configure les deux SID de service `unrestricted` par `ChangeServiceConfig2` après la création SCM ; une erreur échoue la transaction. L'installation utilise les actions transactionnelles MSI standard ; la mise à niveau majeure retire l'ancienne version dans la transaction, avec retour arrière Windows Installer si une étape échoue. Ces comportements, les SID et la préservation effective des données n'ont pas encore été vérifiés dans une VM. La désactivation système du rollback MSI invaliderait cette garantie.

## Construction

Installer localement WiX 5.0.2 comme outil .NET, disposer du SDK .NET 10 et de Python 3, puis choisir un répertoire de sortie neuf :

```powershell
dotnet tool install wix --version 5.0.2 --tool-path C:\LAB_ONLY\wix
powershell -NoProfile -File windows\msi\build.ps1 -OutputDirectory C:\LAB_ONLY\msi-build-01 -WixExe C:\LAB_ONLY\wix\wix.exe
```

Le script exige un worktree propre et publie les quatre projets depuis les sources en `win-x64` autonome : chaque application embarque son runtime .NET, y compris Windows Desktop pour WPF. Il vérifie les fichiers de runtime et les `includedFrameworks`, puis vérifie le `ProductVersion` dans le MSI construit avant d'écrire le manifeste avec SHA-256 et commit Git. Aucun runtime .NET préinstallé n'est exigé. La validation du fonctionnement sur Windows 11 frais et des dépendances natives Windows reste à réaliser. Le résultat de construction est non signé ; il ne constitue pas une RC2 qualifiée.

Pour signer une copie avec un certificat de signature de code auto-signé **LAB_ONLY**, distinct de la CA VPN et présent dans `CurrentUser\My` avec sa clé privée non exportable, exécuter :

```powershell
powershell -NoProfile -File windows\msi\Sign-LabMsi.ps1 -BuildDirectory C:\LAB_ONLY\msi-build-01 -OutputDirectory C:\LAB_ONLY\msi-signed-01 -CertificateThumbprint <empreinte-sha1-publique>
```

Le script contrôle le SHA-256 source et le certificat, signe une copie, puis publie uniquement le certificat public, le SHA-256 du MSI signé et l'empreinte SHA-256 du certificat dans un manifeste distinct. La clé privée reste dans le magasin du compte de signature, hors du dépôt. Aucun certificat n'est ajouté aux magasins de confiance par ce script. L'état Authenticode local peut signaler une racine non approuvée ; la signature sans horodatage devient dépendante de la durée de validité du certificat. La vérification de confiance Authenticode dans la VM DEV et l'accord avec C sur l'ancre de confiance restent requis avant qualification. Le manifeste lui-même n'est pas signé.

## Recette à effectuer sur VM jetable autorisée

Préparer un checkpoint vérifié et une sauvegarde des données et identités existantes ; confirmer réseau privé, miniport exact, service historique absent et espace. Sur cette VM uniquement :

```powershell
msiexec /i Kermaria-VPN-LAB-v0.1.0-rc.2-MSI-0.1.2.msi /l*v install.log
msiexec /i Kermaria-VPN-LAB-v0.1.0-rc.2-MSI-0.1.2.msi /qn /l*v silent.log
msiexec /fa Kermaria-VPN-LAB-v0.1.0-rc.2-MSI-0.1.2.msi /qn /l*v repair.log
msiexec /x Kermaria-VPN-LAB-v0.1.0-rc.2-MSI-0.1.2.msi /qn /l*v uninstall.log
```

Installer deux versions MSI ayant le même UpgradeCode et des versions Windows Installer croissantes pour l'essai de mise à niveau ; une réinstallation de la même version ne le remplace pas. Provoquer un échec contrôlé après `InstallServices` dans un paquet de test séparé et vérifier fichiers, SCM, SID et données avant/après le rollback. Tester aussi les refus miniport absent, ambigu et incompatible, collision historique et service actif ; vérifier lancement WPF, CLI, démarrage SCM avec manifeste valide et sauvegarde effective des identités. Les journaux ne doivent pas contenir de secrets. Ces essais n'ont pas été exécutés ici.
