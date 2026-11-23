# SRV-25 — rattachement du moteur principal au MSI 1.0.27

Contrôle final du 23 novembre 2026 à 08 h 05, heure de Paris.

- Le manifeste installé correspond au MSI 1.0.27 vérifié. Son CMS, les signatures des trois exécutables concernés et la chaîne de révocation ont été contrôlés sous LocalSystem. La vérification LDAP de la révocation échouait depuis la session d’administration distante et réussissait sous l’identité du service.
- Le rattachement a mis à jour les empreintes dans `host.json`, `engine.json`, `engine-authentication-pipe.json` et `ownership.json`. Les quatre originaux ont été sauvegardés dans le répertoire de maintenance privé. La relecture confirme les nouvelles empreintes, les copies d’origine et les ACL protégées. Le premier essai avait restauré les octets d’origine après un écart dans la vérification des ACL. Le second a contrôlé les propriétaires, groupes et règles d’accès.
- Les journaux de politique et d’administration ont gardé leurs empreintes. Le contrôle de la maintenance a aussi confirmé la conservation des fichiers de confiance, de politique et de clés existants. `RemoteAccess` et `SstpSvc` étaient démarrés et l’écoute TCP 443 conservait le même propriétaire. Les tâches temporaires de vérification ont été retirées.

## Blocage du démarrage

Le `--check-config` du host a rendu `0`. Celui du moteur 1.0.27 a rendu `1` sous LocalSystem avec `expired or future document; expired bases cannot be renewed`. Le service principal est resté `Stopped` pendant l’intervention.

Le catalogue de l’autorité du moteur principal contient uniquement la révision 1. Son point de contrôle est aussi en révision 1. Elle a expiré le 19 novembre 2026 à 22 h 10, heure de Paris. Le contrat de continuité refuse d’émettre la révision suivante à partir d’une base expirée. Aucune modification de l’autorité, de la politique ou du point de contrôle n’a été effectuée.
