# Déploiement de la console DEV depuis b519737

## Résultat et périmètre

Le 7 novembre 2026, la console et l'API construites depuis le HEAD d'intégration demandé `b5197378d7ee2ce658d3e74c3118e3a53778ea36` ont été installées sur la VM DEV `KVP-P10-SERVER`, UUID Hyper-V `c31f4734-7a60-4851-8925-a4c70175a0e1`. Le code serveur intégré provient de `4baff7e`. La source a été figée dans un worktree détaché distinct sous `C:\Users\zhounsah\AppData\Local\KermariaVPN\BuildRuns\rc2-console-deploy-b519737\source` ; le worktree d'intégration n'a pas été modifié.

Le service `KermariaVpnControlApiLab` est `Running`, en démarrage manuel, depuis `C:\LAB_ONLY\KermariaVPN\RC2Admin\releases\b519737\api\Kermaria.ControlApi.exe --service-lab`. Son seul listener est `127.0.0.1:5088`. Le magasin update reste activé pour l'administration locale ; la configuration `machine` est absente et aucun listener machine n'est ouvert. Les deux commutateurs de la VM sont privés et aucune route IPv4 par défaut n'a été relevée.

## Artefacts et vérification

- La suite d'intégration Control API a réussi, dont les scénarios locaux d'émission, remise, répétition et refus d'ordres. `dotnet publish` Release `win-x64` autonome avec `-warnaserror` a réussi. La construction Web et ses 31 tests ont réussi. Une première publication .NET lancée en parallèle de la suite a rencontré un conflit de restauration `NETSDK1047` ; relancée seule, elle a réussi sans modification de code.
- Archive locale `C:\Users\zhounsah\AppData\Local\KermariaVPN\BuildRuns\rc2-console-deploy-b519737\api.zip`, SHA-256 `3398FD65D52626ACBF3A2EBF304814667882636F5B77F345E43755D409C6CAD2`. L'archive transférée dans la VM a la même empreinte.
- Manifeste local `C:\Users\zhounsah\AppData\Local\KermariaVPN\BuildRuns\rc2-console-deploy-b519737\manifest.json`, SHA-256 `33F9F6BA8AAAF38ACCD373202437496E0E2433ED4A6AACC4A185D51A9C195D82`. Les 344 fichiers extraits ont été comparés au manifeste par taille et SHA-256, avec contrôle de confinement des chemins.

## Sauvegarde et retour binaire

Avant la bascule, la configuration du service et les deux journaux update ont été copiés dans la VM sous `C:\ProgramData\KermariaVPN\DEV\ControlApi\backups\pre-b519737`, avec comparaison des empreintes. Le dossier `ControlApi` a des ACL explicites protégées, limitées à SYSTEM et Administrateurs ; `backups` et `pre-b519737` héritent uniquement de ces deux entrées. Aucun secret n'a été exporté.

La séquence SCM `228eeaa → b519737 → 228eeaa → b519737` a réussi. Chaque arrêt a été suivi de la disparition de l'écoute 5088 ; chaque démarrage a confirmé le chemin SCM, l'authentification admin, l'état update vide et la seule écoute locale. Les empreintes de la configuration, des deux journaux et de l'exécutable antérieur sont restées identiques pendant les bascules. Le retour arrière est donc vérifié pour **cet état vide**. L'audit est resté append-only et n'a pas été restauré. Si des opérations update sont inscrites plus tard, un nouveau retour binaire exige un contrôle de compatibilité et de l'état anti-rejeu.

## Contrôles HTTP et état final

La page racine et sa ressource JavaScript répondent `200`; les octets de la page correspondent à la release installée. L'API anonyme répond `401`. Les rôles admin et auditeur ont été reconnus. La session admin s'ouvre avec `200`; la déconnexion sans CSRF est refusée avec `403`, puis la déconnexion avec CSRF valide répond `204`. Le journal d'audit contient le refus CSRF et ne contient aucun des deux jetons de configuration.

`GET /api/v1/updates/status` indique une révision absente, zéro paquet, zéro plan et `clientResults.status=unavailable`. Les fichiers `update-store.v1.json` et `machine-orders.v1.json` sont au format 1, chacun avec zéro événement. Aucun catalogue ni paquet n'a été signé, déposé, approuvé ou publié lors de cette opération.

## Limites

Ce contrôle HTTP a été fait dans la VM, sans essai graphique dans un navigateur. Il ne prouve pas une connexion mTLS, la remise d'un ordre à une machine, le téléchargement d'un MSI ni une installation cliente. Le listener machine reste fermé. Le HEAD d'intégration a avancé après la construction jusqu'à `5be50de` par des modifications du client Windows uniquement ; aucun changement supplémentaire sous `server/control-api` ou `server/web` n'a été constaté. Le cache `.vite/` non suivi du worktree Agent C a été laissé intact.
