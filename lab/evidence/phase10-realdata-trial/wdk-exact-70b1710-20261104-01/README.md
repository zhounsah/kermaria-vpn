# EWDK DATA_TRIAL : compilation du 4 novembre 2026

**Périmètre : compilation x64 LAB_ONLY uniquement.** Source figée : `70b1710db041ce7cc23ac3cbcc5b97ef70d6fa1a`, archivée par `git archive` depuis `windows/driver`. SHA-256 de l'archive locale et invitée : `92853A5226A1C128070EA47F52950B30BDC66345B1F2CA192E98A245D75C9051`. Les 332 fichiers de l'archive ont été comparés après compilation aux fichiers extraits, sans différence. VM WDK déjà démarrée, aucun MSBuild ou cl actif au prévol. Compilation avec `SignMode=Off`, `KvpLabDataCandidate=true`, `KvpLabRealDataTrial=true`, sans signature, installation ni chargement. Aucun changement réseau, switch, checkpoint ou production.

| Étape native | Code enregistré | Observation |
| --- | --- | --- |
| SetupBuildEnv | 0 | `setup-build.exitcode` |
| SetupVSEnv | 0 | `setup-vs.exitcode` |
| MSBuild Debug | 0 | `Debug.log`, 0 avertissement, 0 erreur |
| MSBuild Release | 0 | `Release.log`, 0 avertissement, 0 erreur |

Chaque code est capturé immédiatement par le batch effectivement exécuté, `build.cmd`, qui s'arrête sur toute valeur différente de `0`. Les journaux et empreintes sont dans `collection.json`. Les deux binlogs sont conservés localement dans ce dossier et leurs empreintes sont dans le manifeste ; ils ne sont pas versionnés, car les binlogs MSBuild peuvent inclure des variables d'environnement.

| Configuration | Fichier produit | SHA-256 | Signature Authenticode |
| --- | --- | --- | --- |
| Debug | `KermariaVpnLabDataTrial.sys`, 73 216 octets | `3A5A404A9B44381D49C46C9FC7C66CCB21F8E2FECD53256AEF7E6A4C8FD16CD0` | `NotSigned` |
| Release | `KermariaVpnLabDataTrial.sys`, 73 216 octets | `99BA3F191D22E902A649D56FBB47F3EB6626CA6337A6B91FEC60513BCC97E267` | `NotSigned` |

Les SYS restent dans l'invité sous `C:\LAB_ONLY\wdk-exact-70b1710-20261104-01\source\windows\driver\LAB_ONLY_DATA_TRIAL\bin\x64\Debug` et `Release`. Aucun INF ni CAT n'a été généré dans l'arbre pilote de cette compilation. Le modèle source est `windows/driver/package/KermariaVpnLabDataTrial.inx` et il déclare le nom de catalogue `KermariaVpnLabDataTrial.cat` ; ce nom déclaré ne constitue pas un fichier produit. Aucun nom d'INF généré n'est constaté.

## Diagnostic de la campagne précédente

Dans `overnight-wdk-exact-a8b78f72-01`, le message système indiquait un fichier utilisé par un autre processus, le code Debug enregistré était `-1`, et les deux fichiers de log et binlog Debug étaient vides. Ces éléments ne permettent pas d'identifier le fichier verrouillé, son propriétaire, ni de conclure que MSBuild a effectivement démarré. Le batch poursuivait Release indépendamment du code Debug et terminait par `exit /b 0`, ce qui masquait les erreurs. Release a un journal MSBuild de réussite mais aucun fichier de code natif : sa réussite complète ne peut pas être établie. L'interruption de l'appel PowerShell a empêché le manifeste final. La nouvelle campagne, dans un répertoire vierge, ne reproduit pas cette erreur ; elle ne démontre pas sa cause.

## Limites de la collecte de cette campagne

Le batch a enregistré les quatre codes ci-dessus et la sortie du lanceur montre `exit /b 0`. Cependant, le collecteur initial utilisant `Start-Process -Wait` est resté en attente après la fin apparente de `cmd` ; un processus `mspdbsrv.exe` était encore observé, sans preuve qu'il causait l'attente. Le collecteur a été interrompu ; le code de retour natif global du processus batch n'a donc pas été récupéré et reste **inconnu**, comme indiqué par `BatchExitCode: null`. `collect.ps1` a ensuite récupéré les fichiers et les empreintes en lecture seule. `run.ps1` est la version préparée après l'essai, modifiée pour attendre le seul processus avec `WaitForExit()` ; cette modification n'a pas été exécutée dans cette campagne. `build.cmd` est le batch réellement exécuté et fait foi. Aucune seconde compilation n'a été lancée.

Les codes et journaux valident la compilation MSBuild des deux configurations du commit indiqué, avec la limite de collecte du code global ci-dessus. Ils ne valident ni l'exécution réelle NDIS, ni Pause/Halt, ni QUIC, ni un tunnel Ethernet, ni l'installation ou la distribution d'un pilote.
