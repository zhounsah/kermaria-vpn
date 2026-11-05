# Qualification WPF native LAB_ONLY — passe du 5 novembre 2026

## Résultat

**INCOMPLET : lancement arrêté avant démarrage sur échec du contrôle de la tâche.** Le paquet WPF autonome a été compilé et transféré sur C2, puis ses 473 fichiers ont été vérifiés ; la tâche interactive créée a été contrôlée puis supprimée. Aucun nouveau WPF n'a été lancé, aucune capture ni réponse IPC `list/status` sous jeton interactif n'ont été obtenues. Il n'y a eu aucun clic « Connecter ». L'expérience ne prouve donc ni le rendu avec profil réel, ni le fonctionnement du nouveau WPF avec le service réel.

## Source, compilation et paquet

- Worktree demandé, HEAD `f7860b153fbbbdf7732a56d3cbdad739c5cf68c8`. Neuf fichiers WPF/tests étaient modifiés sans commit ; ils ont été conservés. La compilation utilise l'état de travail, et non le seul commit. Aucun instantané complet des sources avant/après compilation n'a été créé : le lien précis entre l'ensemble des fichiers source et le binaire ne peut pas être garanti par le seul HEAD.
- `dotnet build windows/client/Kermaria.Client/Kermaria.Client.csproj --configuration Release -warnaserror` : code 0, zéro avertissement, zéro erreur.
- `dotnet publish windows/client/Kermaria.Client/Kermaria.Client.csproj --configuration Release --runtime win-x64 --self-contained true -warnaserror --output <dossier local neuf>` : code 0. Publication locale `C:\Users\zhounsah\AppData\Local\KermariaVPN\BuildRuns\wpf-ux-native-20261105\package-20261105-0100`.
- Archive locale `C:\Users\zhounsah\AppData\Local\KermariaVPN\BuildRuns\wpf-ux-native-20261105\wpf-only-20261105-0100.zip`, 76 166 897 octets, SHA-256 `283F2EB13FEF3407E1226BA2735BD9EA07FC4FB9A6A7F3C8D958EA6E52CD72AF`. La publication est autonome win-x64 et contient les dépendances du runtime, sans paquet service ni pilote.
- `Kermaria.Client.exe` SHA-256 `AB20E8ACAF152BCE48E8B36EF4F5B24DE5CFB3EDFD21269FE6191AED170528FA` ; `Kermaria.Client.dll` SHA-256 `1662981CA8702D4B761E8B8BFC70C8BB909F63393EA745D5A6495D58CD20797C`. L'exécutable seul ne représente pas le code managé : le manifeste complet est [package-manifest.json](package-manifest.json).

## Contrôles avant mutation C2

À 23:58:59 UTC le 4 novembre : VM ID `69cc8775-23ae-4651-90e7-1804cf8ad68b`, nom `KVP-P10D-C2-DISPOSABLE-20261104`, Running ; switch ID `f0e42b40-096d-4807-aa63-e3dc077f5a96`, Private, avec une carte correspondante. Dans l'invité `KVP-P10D-C2` : zéro route par défaut IPv4/IPv6 et zéro forwarding ; service `KermariaVpnLabAgent` Running sous LocalSystem, PID 4320 ; miniport `Ethernet 2` Disconnected, IfIndex 4 ; console session 1 active `KvpC2Admin`. Le SID individuel de ce compte figurait dans le profil machine version 1 `c2-lab`. Les ACL du fichier et répertoire de profils ne donnaient des droits qu'à SYSTEM et Administrators. Aucun processus `Kermaria.Client.exe`, ni nouveau dossier ni tâche du nom prévu.

Le paquet historique était présent ; son exe avait le SHA-256 `1B30FBF6E9B7BE20736ECF2972CD33563D5F7348B804299B02F0B98EF09102FD`. Il n'a pas été modifié. Les certificats et la politique n'ont pas été renouvelés ; voir [prévol précédent](preflight.md). Aucun trafic VPN n'a été tenté.

## Transfert et contrôles

[Stage-WpfOnly.ps1](Stage-WpfOnly.ps1) a été exécuté une fois, code 0. Il a vérifié l'archive locale, réidentifié l'hôte, la VM et le switch Private, puis ouvert PowerShell Direct vers la seule VM C2. Après nouveau contrôle du service, miniport, SID et absence du dossier, il a créé `C:\LAB_ONLY\KVP-WPF-UX-20261105-0100` avec ACL protégée : contrôle total SYSTEM et Administrators, lecture/exécution du seul SID `KvpC2Admin`. L'archive a été transmise en blocs de 3 Mio via les sessions PowerShell en mémoire, sans fichier de staging sur l'hyperviseur. Le SHA-256 de l'archive invitée puis le nombre, la taille et le SHA-256 de chacun des 473 fichiers extraits ont été comparés au manifeste local ; tous correspondaient. L'ACL héritée de l'exe a été relevée. Résultat complet : [stage-result.json](stage-result.json), horodaté 00:00:57 UTC le 5 novembre.

Le dossier C2 et `wpf.zip` sont conservés pour inspection. Le précédent paquet, le service et le pilote n'ont pas été remplacés.

## Échec de tâche et arrêt

[Launch-WpfC2.ps1](Launch-WpfC2.ps1) a été exécuté une fois. Il a reconfirmé VM, switch, service, miniport, compte console, absence de WPF et les empreintes exe/DLL, puis enregistré une tâche `KVP-WPF-UX-20261105-0100` avec une seule action vers le nouvel exe, `Interactive`, niveau `Limited`, sans déclencheur. Le script s'est arrêté sur son contrôle préalable avec le message exact **`Task mismatch before start`**, code 1. L'instruction `Start-ScheduledTask` n'a pas été atteinte.

Lecture indépendante à 00:02:03 UTC : tâche `Ready`, zéro déclencheur non nul, une action vers le chemin attendu sans argument, principal `KvpC2Admin`, `Interactive`, `Limited`, dernière exécution datée du 30 novembre 1999, aucun processus WPF. Le test `@($t.Triggers).Count` du script peut compter un élément nul ; c'est une explication plausible de l'échec, mais le contrôle fautif n'a pas été instrumenté et sa cause exacte n'est pas prouvée. Aucun correctif ni nouvel essai de lancement dans cette passe conformément à la consigne d'arrêt.

À 00:02:27 UTC, après vérification de l'identité de la tâche, de son action, de l'absence de déclencheur, de processus et de démarrage antérieur, `Unregister-ScheduledTask -TaskName KVP-WPF-UX-20261105-0100 -Confirm:$false` a supprimé uniquement cette tâche. Absence confirmée ; service toujours Running, miniport toujours Disconnected, nouveau dossier conservé : [task-cleanup.json](task-cleanup.json). Aucun nettoyage de pilote, service ou ancien paquet.

## Retour arrière restant

La tâche a déjà été retirée. Le seul reliquat distant volontaire est `C:\LAB_ONLY\KVP-WPF-UX-20261105-0100` (archive et paquet extraits). Pour le retirer ultérieurement sur **C2 uniquement**, revalider le VMId, le switch Private, l'identité de l'invité, l'absence de la tâche et de tout processus exécutant un chemin sous ce dossier ; résoudre le chemin absolu et confirmer qu'il est exactement celui ci-dessus, puis l'administrateur peut exécuter `Remove-Item -LiteralPath 'C:\LAB_ONLY\KVP-WPF-UX-20261105-0100' -Recurse` et vérifier son absence. Ne viser aucun dossier parent ou paquet historique. Ce retrait n'a pas été exécuté ici.

Le binaire ne pourra être qualifié visuellement avec `c2-lab` que lors d'une nouvelle passe distincte, après correction et vérification du contrôle de tâche, avec de nouveau les préconditions actuelles. La connexion VPN reste interdite tant que les certificats, la politique et le relais ne sont pas valides. Aucune opération CA refusée ou similaire, aucun changement de production ou de configuration globale de l'hyperviseur, aucun commit.