# Préparation de l'émission de mises à jour

**Livraison fermée.** L'API peut enregistrer une décision administrative de publication après approbation et nouvelle vérification ; cette décision ne signe ni ne remet d'ordre et n'ouvre pas le téléchargement machine. Les paquets restent en quarantaine. Aucun MSI n'est exécuté.

## Décision administrative de publication

`POST /api/v1/updates/packages/{version}/publish` accepte `{"catalogRevision":1}` avec les mêmes contrôles de principal admin, CSRF, motif, `Idempotency-Key` et audit que les autres mutations. Le catalogue doit être courant et non expiré, le paquet non révoqué et stocké, et une approbation Authenticode antérieure doit lier exactement organisation, révision, version, SHA-256 et pin courant. Le fichier est ouvert sans partage en écriture ou suppression ; sa taille et sa signature ECDSA sont vérifiées, Authenticode et le pin sont revérifiés, puis l'intégrité est recontrôlée. Le catalogue est revérifié juste avant le remplacement durable de l'état.

Une preuve absente, une chaîne indisponible, une révocation ou un catalogue périmé donnent `503` ; un conflit de clé ou de motif donne `409`. La réponse `201`, ou `200` pour un rejeu identique, porte `status: publication_recorded`, `packageStatus: quarantined` et `delivery: unavailable`. Même un rejeu doit repasser la vérification Authenticode courante : une chaîne devenue invalide produit `503`. La décision et son audit interne sont enregistrés ensemble dans l'instantané du stockage, liés à l'organisation, à la révision, au hash et au pin. Le statut de consultation `publication: recorded_historical` indique uniquement une décision historique, pas la validité actuelle de la chaîne ; le paquet reste en quarantaine.

L'audit HTTP d'intention précède le commit et celui du résultat suit le commit. Si le dernier échoue, la réponse peut être `503` alors que la décision est durable ; reprendre avec la même clé et le même motif après réparation de l'audit. Une ancienne version du binaire ne connaît pas l'événement `publication` et ne doit pas ouvrir cet état sans procédure de migration. Les contrôles de révocation dépendent de l'horloge et des sources de révocation Windows ; un changement après la vérification ne peut pas être exclu, d'où une nouvelle vérification obligatoire avant toute future remise.

## Plans administratifs

La route admin existante `POST /api/v1/updates/rollouts` conserve authentification, rôle admin, CSRF, motif, clé d'idempotence et audit. Elle exige désormais pour chaque cible un seul enrôlement `applied` de l'organisation, une empreinte de certificat unique et la même association dans la politique machine signée courante. Une politique absente ou expirée donne `503`, une cible non autorisée ou ambiguë donne `409`. La politique est vérifiée à nouveau juste avant le remplacement durable de l'état ; le verrou des enrôlements et celui du stockage empêchent leurs modifications concurrentes pendant cette opération. La validité du catalogue et l'absence de révocation du paquet sont également revérifiées.

L'enrôlement `applied` est historique : la politique machine signée, limitée à 15 minutes, est l'autorité fraîche complémentaire. Un plan est une intention persistée, pas une publication ou une preuve de connexion. Le statut `targetVerification: unavailable` demeure conservateur pour sa validité actuelle ; tout accès futur doit revérifier l'identité, la politique et la révocation. Les rejeux nécessitent également que les contrôles actuels passent. Si le contrôle échoue pendant le commit, l'instance se ferme jusqu'à réouverture ; aucun plan partiel ne doit être inféré.

## Clé de signature d'ordre

`UpdateOrderSigner` est une primitive interne non raccordée au service. Elle sélectionne exactement un certificat de `LocalMachine\My` par empreinte SHA-256 explicite, vérifie ses dates, refuse un certificat CA et exige une clé privée ECDSA CNG P-256 de machine dont la politique d'export est `None`. Elle compare la clé publique SPKI à la clé de catalogue configurée avant d'utiliser `UpdateAuthority.CreateDeployment`. Elle n'exporte aucune clé privée. Une clé absente, inaccessible, non conforme ou ambiguë est refusée.

Le pin de ce certificat n'est pas encore chargé depuis la configuration protégée et aucune preuve native de clé machine utilisable n'est acquise. La méthode de signature est une primitive : elle ne vérifie pas elle-même le catalogue, le paquet, la politique, la cible ou le journal. Elle ne doit pas être appelée par une route sans une orchestration qui maintienne ces contrôles et leur cohérence jusqu'à l'enregistrement durable de l'ordre.

## Restant avant émission ou téléchargement

- Raccorder la configuration protégée du certificat d'ordre et son audit à la future émission ; la décision de publication enregistrée ne fournit aucune autorisation de remise à elle seule.
- Sous des verrous à ordre défini, revalider cible et révocation, signer l'ordre puis l'enregistrer dans `UpdateMachineJournal` avant toute remise. Un rejeu doit retrouver **les mêmes octets signés** sans générer un nouvel ordre ; la reprise après panne et les cas de perte de réponse restent à tester.
- Définir une liaison vérifiable avec la révision exacte du catalogue directement vérifié par le client, puis une route de téléchargement mTLS ciblée. Avant et pendant la remise, recontrôler catalogue, politique machine, enregistrement d'ordre, intégrité, Authenticode et pin ; définir le comportement en cas de révocation concurrente. Ne pas servir un fichier après perte de propriété ou de preuve.
- Qualifier le signataire CNG et sa non-exportabilité dans une VM DEV, avec vraie identité machine, serveur, catalogue et paquet signé. Aucun test local ne prouve une connexion mTLS, une chaîne Authenticode réelle, une émission ni une installation.

Les tests locaux couvrent la politique signée, expiration, révocation, isolation d'organisation, cibles absentes ou ambiguës, refus d'une clé utilisateur/exportable et une expiration simulée juste avant commit. Les tests HTTP utilisent des enrôlements et un moteur de fixture ; ils ne prouvent pas un enrôlement DEV réel.
