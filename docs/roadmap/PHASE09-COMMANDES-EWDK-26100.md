# Phase 9 — commandes EWDK 26100 prêtes pour PowerShell Direct

**Statut : quatre exécutions WDK effectuées ; Debug/Release x64 et InfVerif réussis à la quatrième.** PowerShell Direct est authentifié sur `KVP-WDK-BUILD-LAB`. Cette procédure ne crée aucun compte, ne change aucune protection et n'installe aucun pilote. Chaque tentative utilise une archive de sources identifiée par commit et déjà déposée dans `C:\LAB_ONLY` ; elle ne retélécharge aucun ISO. Voir les [résultats exacts](../../lab/evidence/phase9-wdk-runs/README.md).

## Entrées et contrôle de cible

- VM Hyper-V : `KVP-WDK-BUILD-LAB`, UUID `e44d8b9f-0649-47e4-be63-065f9a761631`, en marche sur `vSwitch-KVP-WDK-LAB` **Private**. Le script externe revérifie ces trois propriétés avant PowerShell Direct.
- Première archive : commit `79cbd98b6920ca85e56edb71c87691477d284aab`, SHA-256 `949662EF23CCE1767E19A822EA4D68FDD21342638A734050C4BA1C760EBF877C`. La première exécution a vérifié cette empreinte **dans l'invité** et a obtenu des diagnostics MSVC/InfVerif réels dans [le dossier de preuve](../../lab/evidence/phase9-wdk-runs/p9-first-wdk-01/summary.json).
- Révision corrigée : [manifeste](../../lab/evidence/phase9-wdk-runs/source-e0de82b/source-manifest.txt), commit `e0de82bd94fb5331a7345890dc8602873e30a1ca`, SHA-256 `C022CD9C2FD6F1563C393A9E77CA36A9EFB56EC01E4264E83C7C2F9BD1AF4752`, archive déposée dans `C:\LAB_ONLY\LAB_ONLY-source-e0de82b-b2caffd22bf240febc4ecb343706d4d8`. Les empreintes citées sont celles des **sources**, jamais des ISO.
- Révision finale compilée : [manifeste](../../lab/evidence/phase9-wdk-runs/source-3875a5c/source-manifest.txt), commit `3875a5c35e01540b0e2efb52352a80e72c1d266e`, SHA-256 `2A1766380D7B6E84FC1AB41E32889322A55B655C02DAEBF48646732387AB71B3`, archive dans `C:\LAB_ONLY\LAB_ONLY-source-3875a5c-7137d99325794fd9a8939eebf0436a14`. Les empreintes citées sont celles des **sources**, jamais des ISO.
- DVD EWDK dans l'invité : `D:\` observé. Le script exige `LaunchBuildEnv.cmd`, `BuildEnv\SetupBuildEnv.cmd`, `BuildEnv\SetupVSEnv.cmd`, MSBuild et InfVerif aux chemins de l'EWDK 26100 avant de créer le répertoire de preuve.

Depuis RDC-07, utiliser le **PSCredential DPAPI existant** sous `$env:LOCALAPPDATA\KermariaVPN\KVPBuild.cred.xml`, avec le même compte Windows courant. Ne jamais afficher, exporter ou journaliser le mot de passe :

```powershell
$guestCredential = Import-Clixml -LiteralPath (Join-Path $env:LOCALAPPDATA 'KermariaVPN\KVPBuild.cred.xml')
.\windows\driver\invoke-staged-ewdk-lab.ps1 -GuestCredential $guestCredential -RunId 'p9-wdk-signoff-04' -ArchivePath 'C:\LAB_ONLY\LAB_ONLY-source-3875a5c-7137d99325794fd9a8939eebf0436a14\sources-driver-3875a5c.zip' -ArchiveSha256 '2A1766380D7B6E84FC1AB41E32889322A55B655C02DAEBF48646732387AB71B3' -SourceCommit '3875a5c35e01540b0e2efb52352a80e72c1d266e'
$guestCredential = $null
```

Cette invocation est celle du quatrième essai, **déjà exécutée** ; pour la rejouer, remplacer `RunId` par un nouvel identifiant. Le premier script passe le `PSCredential` à WinRM vers SRV-01, ouvre PowerShell Direct sur l'UUID vérifié, transmet en mémoire [le script invité](../../windows/driver/run-staged-ewdk-lab.ps1), puis rapatrie les journaux de premier niveau vers `lab/evidence/phase9-wdk-runs/<RunId>/`. Il n'emploie pas VMConnect pour saisir des commandes. Si l'authentification échoue, aucun contournement ni essai de mot de passe n'est prévu. Les trois répertoires de preuve doivent être absents avant lancement.

## Séquence effective dans l'invité

Le script invité vérifie l'empreinte de l'archive des sources, l'extrait dans un nouveau dossier `C:\LAB_ONLY\wdk-<RunId>`, puis copie le candidat INX vers `KermariaVpnLab-candidate.inf`. Il génère un batch qui exécute, **dans un même `cmd.exe`** :

```cmd
call "D:\BuildEnv\SetupBuildEnv.cmd" amd64
call "D:\BuildEnv\SetupVSEnv.cmd"
where cl
cl /Bv
"D:\Program Files\Microsoft Visual Studio\2022\BuildTools\MSBuild\Current\Bin\MSBuild.exe" -version -nologo
"D:\Program Files\Microsoft Visual Studio\2022\BuildTools\MSBuild\Current\Bin\MSBuild.exe" "C:\LAB_ONLY\wdk-<RunId>\source\windows\driver\KermariaVpnLab.vcxproj" /m:2 /nologo /p:Configuration=Debug /p:Platform=x64 /p:WindowsTargetPlatformVersion=10.0.26100.0 /p:SignMode=Off /bl:"C:\LAB_ONLY\wdk-<RunId>\Debug.binlog"
"D:\Program Files\Microsoft Visual Studio\2022\BuildTools\MSBuild\Current\Bin\MSBuild.exe" "C:\LAB_ONLY\wdk-<RunId>\source\windows\driver\KermariaVpnLab.vcxproj" /m:2 /nologo /p:Configuration=Release /p:Platform=x64 /p:WindowsTargetPlatformVersion=10.0.26100.0 /p:SignMode=Off /bl:"C:\LAB_ONLY\wdk-<RunId>\Release.binlog"
"D:\Program Files\Windows Kits\10\Tools\10.0.26100.0\x64\InfVerif.exe" /w /v "C:\LAB_ONLY\wdk-<RunId>\KermariaVpnLab-candidate.inf"
```

Le batch **continue après un échec Debug** pour conserver aussi le diagnostic Release et InfVerif. Il écrit les codes de sortie distincts, `Debug.log`, `Release.log`, les deux binlogs, `InfVerif-w.log`, les versions et chemins d'outils, puis un `summary.json` avec les éventuels SYS/PDB/INF/CAT observés et leurs empreintes. Les codes de sortie et le contenu des journaux, pas la simple présence des fichiers, décident du résultat. Un INF validé n'est pas un paquet installable ; aucun Inf2Cat, aucune signature et aucune installation ne sont lancés.

Une alternative **manuelle** dans une invite administrateur de l'invité est `D:\LaunchBuildEnv.cmd amd64`, suivi de `SetupVSEnv` dans le nouveau shell, puis des commandes MSBuild et InfVerif ci-dessus. Le script automatisé appelle `SetupBuildEnv.cmd` directement car le `LaunchBuildEnv.cmd` de cette ISO ouvre lui-même `%comspec% /k` ; un `call LaunchBuildEnv.cmd` bloquerait le batch parent. Ce comportement et les chemins d'outils ont été lus en lecture seule sur le média EWDK monté sur SRV-01, sans exécuter ses binaires ni calculer l'empreinte ISO. La documentation Microsoft décrit l'initialisation par LaunchBuildEnv puis SetupVSEnv : [EWDK](https://learn.microsoft.com/en-us/windows-hardware/drivers/download-the-wdk), [InfVerif `/w /v`](https://learn.microsoft.com/en-us/windows-hardware/drivers/devtest/running-infverif-from-the-command-line).

## Après exécution

Inspecter `summary.json` et chaque diagnostic. Conserver séparément « build réussi », « INF validé », « CAT présent » et « pilote fonctionnel » ; les trois derniers ne découlent jamais du premier. Les binlogs peuvent contenir des chemins et des variables d'environnement : les examiner avant publication dans Git. Corriger seulement les erreurs WDK réellement obtenues, puis relancer avec un nouvel `RunId`. Ne pas installer le pilote sans l'autorisation distincte et le retour arrière prévus pour la phase 10.
