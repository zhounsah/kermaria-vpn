# Recette automatisée MSI RC2 — LAB_ONLY

## Mise à niveau manuelle 0.1.5 observée

Le clone isolé `KVP-RC2-MSI-QUAL-CLONE-20261107` a été mis à niveau de 0.1.4 vers 0.1.5 après un checkpoint vérifié. Le journal et les événements Windows Installer indiquent une pose réussie ; l'unique produit est 0.1.5 et les 782 fichiers protégés ont les mêmes chemins et SHA-256 que dans une copie du checkpoint pré-upgrade. Le code de sortie du client `msiexec` n'a pas été capturé parce que PowerShell Direct a repris avant sa fin. L'updater a été relancé séparément. [Preuve, artefact et limites](../../docs/RC2_UPGRADE_015_20261107.md). Cette campagne ne constitue pas la recette automatique complète ni une preuve de mise à jour réseau.

Pour la prochaine exécution native, attendre explicitement le processus **client** Windows Installer avant tout contrôle postérieur :

```powershell
$process = Start-Process -FilePath (Join-Path $env:SystemRoot 'System32\msiexec.exe') `
  -ArgumentList @('/i', ('"' + $msi + '"'), '/qn', '/norestart', '/l*v', ('"' + $log + '"')) `
  -Wait -PassThru
$exitCode = $process.ExitCode
```

Vérifier ensuite le journal et les événements Windows Installer, l'absence du client `msiexec` et l'unicité du produit avant de relancer l'updater. Le processus serveur Windows Installer `/V` n'est pas le client dont le code de sortie est attendu.

La recette négative exécutable est `Test-AbsentMiniport.ps1`. Elle lance réellement `msiexec` dans l'invité et ne donne `PASS_ABSENT_MINIPORT` que si le MSI refuse par son action `CheckPrerequisites` avec le code interne 12, que `msiexec` retourne 1603 et qu'aucun service, fichier d'installation, marqueur ou produit MSI n'est apparu. Un échec d'accès WMI, un autre refus ou un journal incomplet donne `INCONCLUSIVE`. Le script n'installe ni ne retire de pilote.

## Porte avant l'essai négatif

1. Cible exclusive : Hyper-V `KERMARIA-SRV-01.home.bzh`, VM `KVP-RC2-MSI-QUAL-01`, ID `0dd01d15-a487-40e0-956a-bd07318ab7d5`. Confirmer que l'installation de Windows 11 Pro est terminée, que la VM est jetable, que son accès invité administrateur est disponible et qu'aucune autre campagne ne l'utilise.
2. Obtenir un checkpoint de retour récent et en vérifier la restaurabilité selon la procédure du laboratoire. Aucun checkpoint historique ou simple présence d'un checkpoint ne prouve ce retour. `Get-QualificationGate.ps1 -ExpectedCheckpointId <guid>` relit l'ID Hyper-V exact, l'état Running, les disques sous F:, les réseaux privés et le checkpoint exact. Il est en lecture seule. Enregistrer le JSON ; refuser si une vérification échoue. Il ne vérifie pas la restaurabilité.
3. Dans **cette** VM, confirmer le nom invité `KVP-RC2-MSI-01` et relever `Win32_ComputerSystemProduct.UUID` depuis la session PowerShell Direct rattachée à l'ID Hyper-V ci-dessus. Le nom Hyper-V et le nom invité, de même que leurs UUID respectifs, ne sont pas interchangeables. Vérifier le système Windows, le MSI, son SHA-256 et la baseline. Transférer le MSI et le script par un canal autorisé ; ne pas copier d'identité ou secret dans les preuves. Le credential DPAPI indiqué par l'utilisateur réside sur SRV-01 : son utilisation dépend du compte Windows qui l'a chiffré ; ne pas afficher ni exporter son contenu.
4. Dans une session élevée de cet invité, exécuter en remplaçant les valeurs obtenues :

```powershell
powershell -NoProfile -File .\Test-AbsentMiniport.ps1 `
  -ExpectedGuestName KVP-RC2-MSI-01 -ExpectedGuestSmbiosUuid <uuid-smbios-invite> `
  -MsiPath C:\LAB_ONLY\Kermaria-VPN-LAB-v0.1.0-rc.2-MSI-0.1.2.msi `
  -ExpectedMsiSha256 <sha256-exact> -EvidenceDirectory C:\LAB_ONLY\preuve-msi-absent-01
```

Le répertoire de preuve doit être nouveau. Il contient `result.json` et le journal Windows Installer détaillé ; protéger ce dernier, qui peut comporter des chemins et noms locaux. Le script vérifie localement le nom invité, l'UUID SMBIOS, la présence d'un hyperviseur, le SHA-256 du MSI et l'absence initiale du miniport, du service et de l'installation correspondante. Ces contrôles ne remplacent pas la liaison à l'ID Hyper-V et au réseau privé vérifiée à l'étape 2. Un code 1603 seul ne constitue pas une preuve du refus miniport.

## Cycle positif : préparation et critères, non encore automatisés

Une autre VM DEV n'est éligible qu'après un gate séparé : identité exacte et autorisation de la campagne, réseaux privés, miniport DATA_TRIAL unique `0.0.1.4` réellement observé avec son INF, identité et empreinte SYS, aucun agent actif ou en quarantaine dont le rundown soit incertain, sauvegarde des identités/configurations et retour arrière actuel vérifié. Vérifier le service historique avant toute mutation : le MSI le refuse. Ne pas installer ou remplacer de pilote pour satisfaire ce gate.

La recette positive devra automatiser avec journaux et assertions avant/après : installation initiale interactive puis silencieuse sur baseline restaurée, contrôle SCM et SID unrestricted, lancement WPF et CLI, réparation d'un fichier supprimé, désinstallation, conservation des identités et configuration, upgrade entre deux ProductVersion croissantes, refus downgrade, erreur injectée dans un paquet de test après création SCM et rollback comparé à la baseline. Elle devra contrôler les codes MSI, l'état des fichiers, les ProductCode et UpgradeCode, les deux services lorsque le client update sera intégré, ainsi que les empreintes des données protégées sans en exporter le contenu. Un échec de gate arrête la campagne ; ne pas nettoyer ou restaurer automatiquement un état dont la propriété ou le teardown est incertain.

## État observé pendant la préparation

Le 7 novembre 2026, la VM `KVP-RC2-MSI-QUAL-01` a été observée arrêtée puis démarrée pendant la préparation, avec disque sur F:, un commutateur Hyper-V privé et aucun checkpoint relevé. Le gate a bien refusé un identifiant de checkpoint absent. L'installation Windows, l'UUID SMBIOS et l'absence de miniport n'ont pas été observés dans l'invité. L'essai négatif n'a donc pas été lancé.

Les VM `KVP-P10-NDIS-QUAL-01` et `KVP-P10D-C2-DISPOSABLE-20261104` sont des candidates historiques : des preuves antérieures mentionnent `0.0.1.4`, et leur inventaire Hyper-V présente des checkpoints anciens. Ni l'état PnP actuel, ni un checkpoint récent restaurable, ni l'absence de quarantaine ne sont démontrés par cet inventaire. Elles ne sont pas qualifiées pour le cycle positif et aucune mutation n'y a été faite.

L'intégration du client update indépendant attend le contrat et le code de l'agent C. La recette positive et le MSI devront être actualisés après cette intégration. Aucun tag RC2 n'est créé par ce protocole.
