# MSI client Kermaria VPN — prototype LAB_ONLY

La version produit visée est **`v0.1.0-rc.2`**. Le script de construction utilise par défaut `ProductVersion=0.1.2` pour les règles Windows Installer et accepte une version supérieure explicite. La candidate la plus récente testée est le MSI LAB_ONLY signé **0.1.5**, avec [upgrade natif](../../docs/RC2_UPGRADE_015_20261107.md), [réparation native](../../docs/RC2_REPAIR_015_20261107.md), [désinstallation](../../docs/RC2_UNINSTALL_015_20261107.md) et [réinstallation silencieuse sur copie isolée](../../docs/RC2_REINSTALL_015_20261107.md). Le [retour au checkpoint de cette copie](../../docs/RC2_ROLLBACK_COPY_015_20261107.md) est vérifié manuellement ; il ne constitue pas un rollback automatique du client. La recette de livraison et le cycle réseau des mises à jour restent à terminer avant un GO RC2.

Ce paquet MSI x64 construit avec WiX 5 installe le WPF, la CLI, l'agent SCM, le service indépendant `KermariaVpnUpdate` et son helper autonome sous `updater\ApplyLabHelper`. Il ne contient aucun pilote ni identité et n'installe aucun miniport. L'agent SCM est manuel ; le service update est configuré en démarrage automatique après reboot, mais le MSI ne le démarre pas immédiatement. L'agent utilise `--service-lab-pilot` ; le service update utilise `--service`. Avec configuration, identités et ordre signés valides, le service peut copier le helper dans un instantané protégé hors de l'arbre MSI puis lui confier une installation. Le serveur DEV actuel ne délivre pas encore d'ordre et le cycle n'est pas qualifié. L'import du manifeste machine v2, des identités, de la configuration update et des autorisations reste une opération distincte. Les données sous `%ProgramData%\KermariaVpnLab` et `%ProgramData%\KermariaVPN\Update` ne font pas partie des composants MSI et sont conservées.

## Portée et contrôles

Le prévol exécuté par Windows Installer refuse les machines dont le nom ne commence pas par `KVP-`, les hôtes explicitement interdits, l'absence d'hyperviseur, un nombre de pilotes réseau nommés Kermaria différent de un, une version PnP autre que `0.0.1.4`, ou un périphérique absent ou en erreur. Ces contrôles sont des garde-fous, pas une preuve qu'une VM est autorisée ni que le binaire pilote est le DATA_TRIAL attendu : vérifier le paquet, son empreinte et l'isolement de la VM avant tout essai. Les erreurs WMI et les états ambigus refusent l'installation. Le contrôle est aussi exécuté pour une réparation et une mise à niveau. Le retrait vérifie le service mais reste possible si le miniport manque.

Si l'un des deux services existe déjà, le prévol exige qu'il soit arrêté, qu'il pointe exactement vers l'exécutable de ce MSI et que son marqueur HKLM soit présent. Une installation historique est donc refusée ; aucun mécanisme de migration ou de sauvegarde automatique n'est fourni. Les deux services doivent être arrêtés, et la session de l'agent ainsi que la libération du miniport vérifiées avant réparation, mise à niveau ou désinstallation. Un état SCM arrêté ne démontre pas la libération de toutes les ressources noyau. Aucun cycle en présence d'une session VPN active n'est qualifié.

Le MSI configure le service update en démarrage automatique au prochain démarrage Windows, sans demander son démarrage immédiat à la fin de la pose. Après une installation manuelle, la recette doit vérifier la fin de la transaction MSI, démarrer explicitement `KermariaVpnUpdate` puis confirmer `Running` et son PID dans la durée. La simple présence de `msiexec.exe /V` correspond au service Windows Installer et ne prouve pas une installation concurrente ; une garde de recette ne doit pas la confondre avec une transaction active. [Diagnostic de l'upgrade `0.1.4`](DIAGNOSTIC_UPDATER_013_014.md).

Le MSI configure les deux SID de service `unrestricted` par `ChangeServiceConfig2` après la création SCM ; une erreur échoue la transaction. L'installation utilise les actions transactionnelles MSI standard ; la mise à niveau majeure retire l'ancienne version dans la transaction. Sur une copie Windows isolée, installation, réparation, désinstallation, mise à niveau `0.1.2` → `0.1.3` et refus du downgrade ont été observés ; un MSI de test `0.1.4` échouant après `InstallFiles` a laissé les 1 054 fichiers de `0.1.3` identiques au build. Voir [la recette RC2](../../docs/RC2_REPRISE_20261107.md). Plus récemment, le clone a réussi l'upgrade 0.1.4 → 0.1.5 et la réparation 0.1.5 avec 782 fichiers protégés inchangés. La restauration de vraies identités et les cas de coupure réseau ne sont pas qualifiés. La désactivation système du rollback MSI invaliderait cette garantie.

## Construction

Installer localement WiX 5.0.2 comme outil .NET, disposer du SDK .NET 10 et de Python 3, puis choisir un répertoire de sortie neuf :

```powershell
dotnet tool install wix --version 5.0.2 --tool-path C:\LAB_ONLY\wix
C:\LAB_ONLY\wix\wix.exe extension add WixToolset.Util.wixext/5.0.2
powershell -NoProfile -File windows\msi\build.ps1 -OutputDirectory C:\LAB_ONLY\msi-build-01 -WixExe C:\LAB_ONLY\wix\wix.exe
```

Pour produire une candidate de mise à niveau RC2 tout en conservant le paquet `0.1.2` installé sur la VM cible, fournir une `ProductVersion` MSI supérieure dans un autre répertoire neuf :

```powershell
powershell -NoProfile -File windows\msi\build.ps1 -OutputDirectory C:\LAB_ONLY\msi-build-013 -WixExe C:\LAB_ONLY\wix\wix.exe -MsiVersion 0.1.3
```

Le paramètre accepte uniquement `MAJOR.MINOR.PATCH` canonique dans les bornes MSI (255, 255, 65535). La valeur par défaut reste `0.1.2`. Une construction `0.1.3` ne publie pas le paquet et ne déclenche aucune mise à jour ; l'approbation, le catalogue signé et la recette client sont des étapes distinctes.

La [candidate signée `0.1.3` du 7 novembre](../../docs/RC2_UPGRADE_CANDIDATE_20261107.md) a d'abord été contrôlée sans installation, puis installée dans une campagne ultérieure avant les upgrades 0.1.4 et 0.1.5. Aucun de ces paquets n'a été publié via le serveur DEV.

Le script exige un worktree propre et publie les cinq projets depuis les sources en `win-x64` autonome : chaque application embarque son runtime .NET, y compris Windows Desktop pour WPF. Le helper et le service proviennent du même commit ; le script génère `helper-manifest.json` après publication et inclut son SHA-256 dans le manifeste MSI. Il vérifie les fichiers de runtime et les `includedFrameworks`, puis le `ProductVersion` dans le MSI construit avant d'écrire le manifeste avec SHA-256 et commit Git. Aucun runtime .NET préinstallé n'est exigé. La validation du fonctionnement sur Windows 11 frais et des dépendances natives Windows reste à réaliser. Le résultat de construction est non signé ; il ne constitue pas une RC2 qualifiée.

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

Installer deux versions MSI ayant le même UpgradeCode et des versions Windows Installer croissantes pour l'essai de mise à niveau ; une réinstallation de la même version ne le remplace pas. La recette native acquise est détaillée dans [le rapport RC2](../../docs/RC2_REPRISE_20261107.md) et les rapports 0.1.5 ci-dessus. WPF a été ouvert et l'updater 0.1.5 a démarré après reboot sur le clone isolé. Restent à tester : miniport absent/ambigu/incompatible sur des VM adaptées, service actif et session VPN, SCM avec identité mTLS valide, conservation fonctionnelle de vraies identités, coupure réseau et mise à jour déclenchée depuis la console. Les journaux ne doivent pas contenir de secrets.
