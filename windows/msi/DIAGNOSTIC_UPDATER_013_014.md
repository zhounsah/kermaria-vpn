# Diagnostic MSI et SCM après la mise à niveau 0.1.3 → 0.1.4

Analyse statique de la source RC2 `ca33a21` et de la recette locale `BuildRuns/rc2-integration-20261107/native-upgrade-014.ps1`. Aucune commande de ce document n'a été exécutée sur la VM dans le cadre de cette analyse.

Après intégration, une lecture seule des événements de l'invité entre 06:19 et 06:23 a trouvé deux événements SCM `7045` à 06:21:08 pour l'installation des services Kermaria, puis des événements MsiInstaller `1042`, `1033` et `11707` à 06:21:12. Elle n'a pas trouvé de transition SCM `7036`, `7031` ou `7034` liée à l'updater dans cette fenêtre. Cette absence ne départage pas une relance sautée d'un démarrage suivi d'un arrêt. La recette n'a pas journalisé la valeur de sa condition `msiexec` au moment décisif.

## Faits et hypothèses

- `Package.wxs` prévoit une mise à niveau majeure après `InstallInitialize`. Le prévol exige que les deux services existants soient arrêtés. Pour `KermariaVpnUpdate`, `ServiceInstall` définit `Start="auto"` ; `ServiceControl` prévoit l'arrêt et la suppression, sans action de démarrage. Le MSI ne demande donc pas de démarrage immédiat de l'updater. Le code `msiexec` 0 atteste la réussite de la transaction MSI, pas le fonctionnement ultérieur du service.
- La recette arrête l'updater, attend `Stopped`, lance `msiexec` avec `-Wait`, puis, dans `finally`, n'exécute `Start-Service` et l'attente de `Running` que si **aucun** processus nommé `msiexec` n'est présent. Ce test inclut le processus de service Windows Installer `/V`, même s'il ne prouve pas une installation concurrente. Si ce processus existait au moment exact du test, la relance aurait été sautée silencieusement et le résultat `Stopped` serait compatible avec la recette.
- Le rapport [de qualification](../../docs/RC2_INVENTAIRE_MSI_014_20261107.md) mentionne un `msiexec.exe /V` lors d'un contrôle ultérieur, pas au moment du test dans `finally`. Il ne prouve donc pas que la condition a sauté la relance. Si `Start-Service` et `WaitForStatus` se sont terminés normalement, un arrêt ultérieur avant la lecture reste une autre possibilité. Une erreur de démarrage ou d'attente serait normalement propagée par la recette ; sans sa sortie et ses erreurs complètes, on ne peut pas reconstituer précisément le chemin suivi.
- Le rapport constate une relance séparée, puis `Running/Auto` à plusieurs instants. Il ne démontre ni la raison de l'état initial ni la stabilité pour toutes les mises à niveau. Aucun correctif MSI n'est justifié par ces éléments seuls : démarrer systématiquement le service modifierait aussi le contrat actuel de provisionnement et ne résoudrait pas une cause encore inconnue.

## Protocole de diagnostic en lecture seule

À appliquer uniquement sur des journaux déjà conservés ou lors d'une collecte future autorisée. Ne pas réinstaller, redémarrer un service ou une VM, modifier SCM, supprimer des journaux, ni rejouer la recette pour cette analyse. Conserver les heures avec fuseau ou UTC et éviter d'exporter configurations ou secrets.

1. Retrouver la sortie complète de `native-upgrade-014.ps1`, y compris les erreurs et leurs horodatages, ainsi que la date précise de la première lecture `Stopped` et celle de la relance séparée. Rechercher une trace indépendante du passage dans le `if` de `finally` ou de la présence de `msiexec` à cet instant. Sans trace, cette branche ne peut pas être déterminée rétrospectivement par le seul résultat MSI.
2. Lire le journal MSI existant `upgrade-013-to-014.log` autour de `StopServices`, `DeleteServices`, `InstallServices`, `StartServices`, `RemoveExistingProducts`, `InstallFinalize`, des erreurs et de la fin de transaction. Corréler ses heures avec la recette. Les lignes MSI ne prouvent pas à elles seules qu'un `Start-Service` externe a été lancé ou ignoré.
3. Consulter les événements existants **System** de `Service Control Manager` autour de l'opération, notamment 7036, 7031 et 7034, en recherchant le nom et le nom affiché du service. Examiner aussi les événements Application et Windows Installer relatifs à la même fenêtre ; un événement absent ne prouve pas qu'une action n'a pas eu lieu. S'il existe un arrêt inattendu, corréler avec les erreurs applicatives, le PID et les heures disponibles. Préserver le texte et les identifiants des événements pour distinguer arrêt demandé, échec et terminaison inattendue.
4. Si une observation future est autorisée, relever sans mutation l'état SCM, le PID, le type de démarrage et les processus Windows Installer avec leur ligne de commande. Ce relevé décrit uniquement son instant ; il ne démontre pas l'état antérieur au `if`. Par exemple, dans l'invité concerné :

```powershell
Get-CimInstance Win32_Service -Filter "Name='KermariaVpnUpdate'" |
    Select-Object Name, State, StartMode, ProcessId, ExitCode, ServiceSpecificExitCode
Get-CimInstance Win32_Process -Filter "Name='msiexec.exe'" |
    Select-Object ProcessId, ParentProcessId, CreationDate, CommandLine
```

5. Conclure « branche de relance sautée » seulement avec une trace contemporaine suffisante ; conclure « démarré puis arrêté » seulement avec une chronologie SCM ou une autre preuve fiable. Sinon conserver la cause `indéterminée`. Un éventuel changement de recette devra enregistrer explicitement chaque décision et vérifier l'état final, tout en conservant une gestion sûre d'une installation réellement concurrente ; sa validation native nécessite une autorisation et une recette distinctes.
