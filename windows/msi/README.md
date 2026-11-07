# MSI client Kermaria VPN — prototype LAB_ONLY

Ce paquet MSI x64 construit avec WiX 5 installe le WPF, la CLI et l'agent SCM. Il ne contient aucun pilote ni identité et n'installe aucun miniport. Le service `KermariaVpnLabAgent` est manuel, sans redémarrage automatique et sans démarrage par le MSI ; il utilise `--service-lab-pilot`. L'import du manifeste machine v2, des identités et des autorisations reste une opération distincte. Les données sous `%ProgramData%\KermariaVpnLab` ne font pas partie des composants MSI et sont conservées.

## Portée et contrôles

Le prévol exécuté par Windows Installer refuse les machines dont le nom ne commence pas par `KVP-`, les hôtes explicitement interdits, l'absence d'hyperviseur, un nombre de pilotes réseau nommés Kermaria différent de un, une version PnP autre que `0.0.1.4`, ou un périphérique absent ou en erreur. Ces contrôles sont des garde-fous, pas une preuve qu'une VM est autorisée ni que le binaire pilote est le DATA_TRIAL attendu : vérifier le paquet, son empreinte et l'isolement de la VM avant tout essai. Les erreurs WMI et les états ambigus refusent l'installation. Le contrôle est aussi exécuté pour une réparation et une mise à niveau. Le retrait vérifie le service mais reste possible si le miniport manque.

Si le service existe déjà, le prévol exige qu'il soit arrêté, qu'il pointe exactement vers l'agent de ce MSI et que son marqueur HKLM soit présent. Une installation historique est donc refusée ; aucun mécanisme de migration ou de sauvegarde automatique n'est fourni. Le service doit être arrêté et sa session ainsi que la libération du miniport vérifiées par l'opérateur avant réparation, mise à niveau ou désinstallation. Un état SCM arrêté ne démontre pas la libération de toutes les ressources noyau. Aucun cycle en présence d'une session VPN active n'est qualifié.

Le MSI configure le SID de service `unrestricted` par `ChangeServiceConfig2` après la création SCM ; une erreur échoue la transaction. L'installation utilise les actions transactionnelles MSI standard ; la mise à niveau majeure retire l'ancienne version dans la transaction, avec retour arrière Windows Installer si une étape échoue. Ces comportements, le SID et la préservation effective des données n'ont pas encore été vérifiés dans une VM. La désactivation système du rollback MSI invaliderait cette garantie.

## Construction

Installer localement WiX 5.0.2 comme outil .NET, disposer du SDK .NET 10 et de Python 3, puis choisir un répertoire de sortie neuf :

```powershell
dotnet tool install wix --version 5.0.2 --tool-path C:\LAB_ONLY\wix
powershell -NoProfile -File windows\msi\build.ps1 -OutputDirectory C:\LAB_ONLY\msi-build-01 -WixExe C:\LAB_ONLY\wix\wix.exe
```

Le script exige un worktree propre et publie les trois projets depuis les sources en `win-x64` autonome : chaque application embarque son runtime .NET, y compris Windows Desktop pour WPF. Il vérifie les fichiers de runtime et les `includedFrameworks` avant de construire le prévol, le MSI et son manifeste avec SHA-256 et commit Git. Aucun runtime .NET préinstallé n'est exigé. La validation du fonctionnement sur Windows 11 frais et des dépendances natives Windows reste à réaliser. Le MSI n'est pas signé et le manifeste n'est pas une signature ; il est réservé à l'examen et aux essais sur VM DEV autorisée. Il ne constitue pas une RC2 qualifiée.

## Recette à effectuer sur VM jetable autorisée

Préparer un checkpoint vérifié et une sauvegarde des données et identités existantes ; confirmer réseau privé, miniport exact, service historique absent et espace. Sur cette VM uniquement :

```powershell
msiexec /i Kermaria-VPN-LAB-0.1.2.msi /l*v install.log
msiexec /i Kermaria-VPN-LAB-0.1.2.msi /qn /l*v silent.log
msiexec /fa Kermaria-VPN-LAB-0.1.2.msi /qn /l*v repair.log
msiexec /x Kermaria-VPN-LAB-0.1.2.msi /qn /l*v uninstall.log
```

Installer deux versions MSI ayant le même UpgradeCode et des versions Windows Installer croissantes pour l'essai de mise à niveau ; une réinstallation de la même version ne le remplace pas. Provoquer un échec contrôlé après `InstallServices` dans un paquet de test séparé et vérifier fichiers, SCM, SID et données avant/après le rollback. Tester aussi les refus miniport absent, ambigu et incompatible, collision historique et service actif ; vérifier lancement WPF, CLI, démarrage SCM avec manifeste valide et sauvegarde effective des identités. Les journaux ne doivent pas contenir de secrets. Ces essais n'ont pas été exécutés ici.
