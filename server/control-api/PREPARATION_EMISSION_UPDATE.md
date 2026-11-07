# Préparation de l'émission de mises à jour

**Livraison fermée.** Cette tranche limite la création des plans et prépare la sélection d'une clé d'ordre. Elle n'ajoute pas de commande de publication, ne signe ni ne remet d'ordre depuis l'API et n'ouvre pas le téléchargement machine. Les paquets restent en quarantaine. Aucun MSI n'est exécuté.

## Plans administratifs

La route admin existante `POST /api/v1/updates/rollouts` conserve authentification, rôle admin, CSRF, motif, clé d'idempotence et audit. Elle exige désormais pour chaque cible un seul enrôlement `applied` de l'organisation, une empreinte de certificat unique et la même association dans la politique machine signée courante. Une politique absente ou expirée donne `503`, une cible non autorisée ou ambiguë donne `409`. La politique est vérifiée à nouveau juste avant le remplacement durable de l'état ; le verrou des enrôlements et celui du stockage empêchent leurs modifications concurrentes pendant cette opération. La validité du catalogue et l'absence de révocation du paquet sont également revérifiées.

L'enrôlement `applied` est historique : la politique machine signée, limitée à 15 minutes, est l'autorité fraîche complémentaire. Un plan est une intention persistée, pas une publication ou une preuve de connexion. Le statut `targetVerification: unavailable` demeure conservateur pour sa validité actuelle ; tout accès futur doit revérifier l'identité, la politique et la révocation. Les rejeux nécessitent également que les contrôles actuels passent. Si le contrôle échoue pendant le commit, l'instance se ferme jusqu'à réouverture ; aucun plan partiel ne doit être inféré.

## Clé de signature d'ordre

`UpdateOrderSigner` est une primitive interne non raccordée au service. Elle sélectionne exactement un certificat de `LocalMachine\My` par empreinte SHA-256 explicite, vérifie ses dates, refuse un certificat CA et exige une clé privée ECDSA CNG P-256 de machine dont la politique d'export est `None`. Elle compare la clé publique SPKI à la clé de catalogue configurée avant d'utiliser `UpdateAuthority.CreateDeployment`. Elle n'exporte aucune clé privée. Une clé absente, inaccessible, non conforme ou ambiguë est refusée.

Le pin de ce certificat n'est pas encore chargé depuis la configuration protégée et aucune preuve native de clé machine utilisable n'est acquise. La méthode de signature est une primitive : elle ne vérifie pas elle-même le catalogue, le paquet, la politique, la cible ou le journal. Elle ne doit pas être appelée par une route sans une orchestration qui maintienne ces contrôles et leur cohérence jusqu'à l'enregistrement durable de l'ordre.

## Restant avant émission ou téléchargement

- Ajouter la publication explicite admin et son événement durable idempotent, avec configuration protégée du certificat d'ordre et audit ; vérifier l'approbation Authenticode courante et le pin serveur.
- Sous des verrous à ordre défini, revalider cible et révocation, signer l'ordre puis l'enregistrer dans `UpdateMachineJournal` avant toute remise. Un rejeu doit retrouver **les mêmes octets signés** sans générer un nouvel ordre ; la reprise après panne et les cas de perte de réponse restent à tester.
- Définir une liaison vérifiable avec la révision exacte du catalogue directement vérifié par le client, puis une route de téléchargement mTLS ciblée. Avant et pendant la remise, recontrôler catalogue, politique machine, enregistrement d'ordre, intégrité, Authenticode et pin ; définir le comportement en cas de révocation concurrente. Ne pas servir un fichier après perte de propriété ou de preuve.
- Qualifier le signataire CNG et sa non-exportabilité dans une VM DEV, avec vraie identité machine, serveur, catalogue et paquet signé. Aucun test local ne prouve une connexion mTLS, une chaîne Authenticode réelle, une émission ni une installation.

Les tests locaux couvrent la politique signée, expiration, révocation, isolation d'organisation, cibles absentes ou ambiguës, refus d'une clé utilisateur/exportable et une expiration simulée juste avant commit. Les tests HTTP utilisent des enrôlements et un moteur de fixture ; ils ne prouvent pas un enrôlement DEV réel.
