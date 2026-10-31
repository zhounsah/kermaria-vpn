# Phase 4 — lecture API du moteur réel, LAB_ONLY

Essai local du 31 octobre 2026 après intégration du serveur Linux à politique Ed25519 v2 et de l'API .NET. Un serveur `kvp-server-lab` sous WSL écoutait sur `127.0.0.1:44555` (QUIC) et `127.0.0.1:5091` (statut interne) avec une politique éphémère `org-lab/l2` et un journal de révisions local. L'API Windows écoutait sur `127.0.0.1:5089` avec trois jetons de laboratoire distincts, sans valeur dans le dépôt. Les requêtes HTTP ci-dessous étaient authentifiées comme administrateur ; l'organisation était imposée côté serveur.

| Étape | Observation API |
|---|---|
| Avant connexion | `GET /api/v1/engine/status` : moteur `available`, hub `l2`, ports 1/2 `disconnected`, aucune session. `GET /api/v1/engine/statistics` : `hubs=1`, `ports=2`, `connectedPorts=0`, `sessions=0`, `source=engine_snapshot`. |
| Client A admis | Le binaire Linux `kvp-probe-lab` a affiché `LAB_ONLY CONNECTED`. `GET /api/v1/sessions` : une session `l2/1`, état `connected`, `source=engine` ; `GET /api/v1/engine/ports` : port 1 `connected`, port 2 `disconnected` ; statistiques : `connectedPorts=1`, `sessions=1`. |
| Fermeture explicite | Le client a affiché `CLOSED`. La nouvelle lecture renvoie `sessions=0`, `connectedPorts=0`, `source=engine_snapshot`. Le journal structuré du serveur a émis `session_closed`. |
| Redémarrage | Le serveur a redémarré avec la même politique et le même journal de révisions avant la connexion observée. Le redémarrage a réussi ; les tests multiprocessus couvrent séparément le rejet d'une ancienne politique. |

La fixture de certificats et le journal de révisions ont été générés dans un dossier `/tmp/kvplab-*` propre à cet essai, puis supprimés après arrêt du client, du serveur et de l'API. Aucun jeton ni clé privée n'est archivé ici. Les statistiques sont des **comptes d'instantané** ; elles ne représentent pas le débit ou les octets. La création de hub disponible dans la console demeure simulée. Cet essai confirme la lecture réelle et cohérente d'une session, sans valider une commande administrative de mutation, un RBAC produit, Windows serveur, ni la production.
