# Console DEV : déploiement de 228eeaa

## Périmètre et résultat

Le 7 novembre 2026, la console et l'API construites depuis le commit d'intégration `228eeaa75ea23bb26d7ddef772fd17d2f997aad0` ont été installées et vérifiées sur la VM DEV `KVP-P10-SERVER`, UUID Hyper-V `c31f4734-7a60-4851-8925-a4c70175a0e1`. La branche d'intégration a ensuite avancé jusqu'à `6ab162e` : le seul commit supplémentaire constaté concerne la documentation, sans modification sous `server/control-api` ou `server/web`. Le worktree d'intégration n'a pas été modifié par cette opération.

Le service `KermariaVpnControlApiLab` est en cours d'exécution, démarrage manuel, depuis `C:\LAB_ONLY\KermariaVPN\RC2Admin\releases\228eeaa\api\Kermaria.ControlApi.exe` avec `--service-lab`. Sa seule écoute est `127.0.0.1:5088`. Le magasin de mises à jour est activé pour l'administration locale ; la configuration machine reste absente et le listener machine désactivé. La VM possède deux commutateurs privés et aucune route IPv4 par défaut. Le mode reste **LAB_ONLY**.

## Construction et intégrité

- Source construite dans un worktree détaché distinct : `C:\Users\zhounsah\AppData\Local\KermariaVPN\BuildRuns\rc2-console-deploy-228eeaa\source`.
- Publication .NET `win-x64` autonome en Release avec avertissements traités en erreurs ; suite d'intégration API réussie. Construction Web réussie et 31 tests Web réussis.
- Archive locale : `C:\Users\zhounsah\AppData\Local\KermariaVPN\BuildRuns\rc2-console-deploy-228eeaa\api.zip`, SHA-256 `A961A6F01FF8521E3B224AB4F751F3D5912BCE010D48DA4E3A041217394C2EA3`. Son empreinte a été vérifiée après transfert dans la VM.
- Les 344 fichiers extraits ont été comparés, taille et SHA-256, au manifeste local `C:\Users\zhounsah\AppData\Local\KermariaVPN\BuildRuns\rc2-console-deploy-228eeaa\manifest.json`, dont le SHA-256 est `A13BC2A1F3E13A9562397A6DBE7A2A36EA8B4E5C6E08278186EDE8BF5CE60BCF`.

## Sauvegarde, reprise et contrôles natifs

La précédente version `15e8989` reste présente dans son répertoire de release. Avant toute bascule, une copie de la configuration et des deux journaux update a été créée sous `C:\ProgramData\KermariaVPN\DEV\ControlApi\backups\pre-228eeaa` dans la VM, sous la hiérarchie à ACL protégée ; les trois empreintes ont été comparées aux originaux. La configuration et les éventuels secrets restent dans la VM et ne figurent pas dans ce rapport.

La séquence SCM `15e8989 → 228eeaa → 15e8989 → 228eeaa` a été exécutée ; à chaque arrêt, l'absence d'écoute sur le port 5088 a été vérifiée. La configuration, les deux journaux update et l'exécutable précédent ont conservé leurs empreintes pendant les bascules. Le retour arrière est ainsi vérifié pour cet état vide : il ne faut pas restaurer les anciens journaux ou revenir à l'ancien binaire après de nouvelles opérations update sans examiner la compatibilité et réconcilier l'état anti-rejeu. L'audit existant est conservé et continue à être alimenté ; il n'a pas été restauré.

Une première séquence a été annulée automatiquement vers `15e8989` après l'échec du contrôle textuel de la page : le décodage PowerShell de la réponse HTTP différait de celui du fichier local. La comparaison des octets HTTP a confirmé l'identité avec le fichier servi. Après correction de ce seul contrôle et réutilisation de la sauvegarde vérifiée, la séquence complète a réussi.

Depuis la VM, la page racine et sa ressource JavaScript répondent `200` ; les octets de la page correspondent à la release déployée. L'API sans authentification répond `401` ; les rôles admin et auditeur ont été vérifiés. L'ouverture de session admin répond `200`, la déconnexion sans CSRF `403`, puis la déconnexion avec CSRF valide `204`. L'audit contient le refus CSRF et ne contient aucun des deux jetons de configuration.

L'état update retourné indique une révision de catalogue absente, zéro paquet, zéro plan et `clientResults.status=unavailable`. Les journaux `update-store.v1.json` et `machine-orders.v1.json` restent chacun au format 1 avec zéro événement. Aucun paquet ni catalogue n'a été signé, déposé, approuvé ou publié pendant cette intervention.

## Limites

Les contrôles HTTP locaux et les tests automatisés ne constituent pas une qualification visuelle dans un navigateur ni une preuve de publication ou de livraison à une machine. Aucun enrôlement machine, test mTLS client, ordre, installation MSI ou déploiement de production n'a été effectué. La distribution reste fermée tant qu'une identité machine et sa configuration ne sont pas établies. Le cache non suivi `.vite/` du worktree Agent C a été laissé intact.
