# Contrat proposé : administration des mises à jour

**Routes administratives implémentées et testées localement, désactivées par défaut.** Le programme peut ouvrir un stockage uniquement après activation LAB_ONLY, initialisation explicite et contrôles décrits dans [DEMARRAGE_UPDATE_LAB.md](DEMARRAGE_UPDATE_LAB.md). Sans stockage les routes répondent `503` après authentification. La remise machine est conditionnelle au listener mTLS, au signataire, à la politique, au catalogue, au plan et au paquet publié ; voir [le contrat actuel](MACHINE_UPDATE_DELIVERY_LAB.md). Ce branchement est une capacité de laboratoire, pas une validation de déploiement.

Les mutations exigent une session admin authentifiée, le contrôle CSRF applicable, `Idempotency-Key: <UUID>` et `X-Action-Reason: <motif>`. L'organisation vient du principal authentifié. Réponses proposées : `201` création, `200` rejeu identique, `409` conflit ou révision périmée, `403` rôle refusé, `503` audit ou stockage indisponible ; entrée mal formée `400`. L'heure provient du serveur. Les détails de l'audit ne doivent contenir ni motif en clair ni secrets.

Le raccordement doit réutiliser le middleware existant et le `Principal` de `HttpContext.Items["principal"]`, avec vérifications explicites du rôle et de l'organisation, ainsi que la protection CSRF des sessions ; `RequireAuthorization` ne remplace pas ce mécanisme. Les futures routes machine doivent identifier et autoriser le certificat machine par leur propre chemin mTLS, sans réutiliser le principal navigateur.

## Catalogue

`POST /api/v1/updates/catalogs`, `application/json` :

```json
{"payload":"<BASE64_OCTETS_JSON>","signature":"<BASE64_P1363>"}
```

Réponse `{"organization":"org-lab","revision":5,"status":"stored"}`. La signature ECDSA P-256/SHA-256 couvre les octets exacts de `payload`. Le serveur valide organisation, signature, expiration, unicité et révision croissante, et conserve l'enveloppe complète. Les clés de confiance doivent être provisionnées de façon protégée.

## Paquet

`POST /api/v1/updates/packages/{version}?catalogRevision=5`, `application/octet-stream`, corps binaire MSI borné. Les champs taille, SHA-256 et signature ECDSA sont ceux du catalogue signé de cette révision ; une révision différente de celle qui autorise l'opération est refusée.

Réponse `{"version":"0.1.2","catalogRevision":5,"sha256":"<HEX_SHA256>","status":"quarantined"}`. L'[approbation Authenticode](APPROBATION_AUTHENTICODE_LAB.md) enregistre une preuve historique et maintient la quarantaine. Une signature ECDSA du hash ne remplace pas Authenticode.

`POST /api/v1/updates/packages/{version}/publish`, avec `{"catalogRevision":5}`, enregistre une décision administrative après approbation et nouvelle vérification Authenticode. La réponse indique `publication_recorded`, `quarantined` et `delivery: not_asserted` : cet appel ne prouve aucune remise. Une machine ne peut recevoir le paquet qu'après les contrôles du [listener dédié](MACHINE_UPDATE_DELIVERY_LAB.md). Contrôles et reprise administratifs sont détaillés dans [PREPARATION_EMISSION_UPDATE.md](PREPARATION_EMISSION_UPDATE.md).

## Plan

`POST /api/v1/updates/rollouts`, `application/json` :

```json
{"catalogRevision":5,"version":"0.1.2","clients":["client-a"],"notBefore":"2026-11-07T12:00:00Z","batchSize":1,"intervalMinutes":30}
```

Réponse `{"rolloutId":"<UUID>","catalogRevision":5,"status":"planned","targetVerification":"unavailable"}`. L'UUID est la clé d'idempotence de la création. La cible est une liste ordonnée et unique d'identifiants ; lot et intervalle expriment une planification. À la création, chaque cible doit avoir un enrôlement `applied` non ambigu dans l'organisation et correspondre à la politique machine signée fraîche ; ces éléments sont revérifiés avant le commit. Le plan reste une intention non publiable, et sa validité actuelle n'est pas attestée par le statut. Voir [PREPARATION_EMISSION_UPDATE.md](PREPARATION_EMISSION_UPDATE.md).

## État

`GET /api/v1/updates/status` est proposé en lecture pour admin et auditeur :

```json
{"catalogRevision":5,"catalogStatus":"stored","packages":[{"version":"0.1.2","sha256":"<HEX_SHA256>","status":"quarantined"}],"rollouts":[{"rolloutId":"<UUID>","version":"0.1.2","catalogRevision":5,"status":"planned","targetVerification":"unavailable"}],"clientResults":{"status":"unavailable"}}
```

Sans catalogue : `catalogRevision: null` et tableaux vides. Les résultats client restent `unavailable` sans source authentifiée et persistée ; aucun état de connexion ou d'installation ne doit être déduit d'une intention.

## Blocages avant raccordement réel

Le stockage refuse qu'une version déjà enregistrée change de séquence, d'empreinte, de taille ou de signature ; une version révoquée ne peut pas être réactivée et toute nouvelle version doit recevoir une séquence supérieure aux précédentes. Ces contrôles sont reconstruits au redémarrage.

Le stockage local `UpdateStore` conserve l'enveloppe du catalogue et lie chaque paquet à son organisation, sa révision et sa version ; il vérifie également son contenu contre l'empreinte et la signature ECDSA du catalogue. Il suppose un répertoire local protégé par l'opérateur : ACL, racines de confiance et récupération après restauration restent à qualifier avant exposition. L'objet `Principal` fourni au stockage n'est pas une authentification ; les routes utilisent le principal du middleware existant. Le motif est normalisé par `Trim`, haché et inclus dans l'empreinte d'idempotence : la même clé avec un autre motif est un conflit.

La qualification native de la validation Authenticode serveur, la qualification du pin client, l'autorité de signature LAB_ONLY séparée, la vérification **directe du catalogue signé par le client** et leur liaison commune au paquet restent à achever. L'ordre signé du client transporte un hash ; cela ne prouve pas que le client ait vérifié lui-même le catalogue. Le listener machine comporte les routes décrites ci-dessous. Le journal durable existe et la réception s'y raccorde ; la création et la délivrance d'ordres ne sont pas raccordées. Le rollback n'est pas qualifié. Aucun GO n'est acquis.

Le stockage journalise les opérations acceptées dans la même transaction que l'état. Les routes tracent les tentatives, refus, rejeux et résultats via l'audit existant ; elles refusent la mutation si l'audit préalable échoue. Si l'audit du résultat échoue après commit, elles répondent `503` : un rejeu identique doit récupérer le résultat. La protection du répertoire et des clés doit empêcher les modifications non autorisées ; le journal n'est pas ancré contre la restauration ou l'altération par un administrateur privilégié. Le transfert binaire HTTP est lu de façon synchrone dans la limite exacte déclarée par le catalogue ; disponibilité et comportement sous clients lents restent à qualifier avant activation.

## Contrat machine préparatoire

Le listener machine existant exige TLS et certificat client, puis lie son empreinte à un unique enrôlement appliqué de l'organisation. Il refuse les cookies, jetons Bearer, origines navigateur et paramètres de requête. `GET /machine/v1/updates/catalog` est prévu pour retourner l’enveloppe JSON `payload`/`signature` du catalogue courant signé et non expiré de l’organisation. Il exige une politique machine signée courante en plus de l’enrôlement historique ; une autorité absente ou expirée renvoie `503`, et une identité ou association refusée renvoie `403`. Le client doit vérifier lui-même signature, organisation, expiration, révision et association au paquet, et conserver sa protection anti-rejeu. Cette route n’a pas encore été qualifiée en mTLS réel.

`GET /machine/v1/updates/poll` répond actuellement `503` après authentification : aucun ordre n'est délivré.

`POST /machine/v1/updates/results` accepte uniquement `application/json` et un en-tête `Idempotency-Key` égal à `eventId`. Le corps est borné à 4096 octets, avec tous les champs obligatoires :

```json
{"deploymentId":"<UUID>","sequence":7,"eventId":"<UUID>","state":"failed","version":"0.1.2"}
```

`state` vaut `installed`, `failed`, `rollback_succeeded` ou `rollback_failed`. Les erreurs libres et les commandes ne sont pas acceptées. La route journalise la tentative, refuse l'identité invalide (`403`) et le format invalide (`400`), vérifie une politique machine signée courante, indépendante de la connexion VPN, puis enregistre le résultat dans le journal durable uniquement si un ordre préalablement enregistré correspond à la même organisation, au certificat, au poste, au déploiement, à la séquence et à la version. Un résultat enregistré ou rejoué à l’identique reçoit `200` ; un ordre non reconnu ou un conflit reçoit `409`, et un journal indisponible reçoit `503`. Les ordres ne sont pas encore émis par le serveur : cette route ne peut donc pas encore achever un cycle réel. Le client devra conserver son résultat et le reprendre avec le même `eventId` après indisponibilité. Les tests actuels couvrent le parseur, l’identité et le journal, sans test mTLS natif ni publication.

`GET /api/v1/updates/results` est réservé aux principaux autorisés à observer. Il retourne les résultats déjà persistés pour leur organisation ; ce sont des déclarations authentifiées, pas une vérification indépendante de l’état du poste. Il répond `503` si le journal est indisponible.

La preuve courante d’association machine/organisation est fournie par une politique machine signée à durée courte, indépendante de la session VPN. Son émission, son renouvellement, l’horloge de la VM, la révocation et la protection contre restauration du stockage restent à qualifier. Sans politique disponible, les routes restent fermées.

## Politique machine signée

`POST /api/v1/updates/machine-policy` est une mutation admin soumise au principal, CSRF, idempotence et audit habituels. Elle accepte une enveloppe `payload`/`signature` ECDSA P-256/SHA-256 P1363 signée par la clé de catalogue configurée. Le contenu UTF-8 exact suit cette forme :

```json
{"schema":"kermaria-update-machine-policy-v1","organization":"org-lab","revision":1,"expiresAt":"2026-11-07T12:10:00Z","clients":[{"clientId":"client-a","certificateSha256":"<SHA256_MINUSCULE>"}]}
```

La révision doit croître et l’expiration se situer dans les quinze minutes suivant la réception. Les couples poste/certificat sont uniques ; une liste vide retire toute autorisation. Un nouveau document signé est nécessaire pour révoquer ou renouveler la politique. Le serveur conserve l’enveloppe et sa révision dans l’audit durable. Les contrôles d’autorisation et l’enregistrement d’un résultat partagent le verrou du stockage, afin qu’une révocation enregistrée ne soit pas contournée par un résultat concurrent. Le certificat TLS doit également correspondre à un enrôlement appliqué unique et réussir la validation de chaîne. Les tests couvrent signatures, expiration, révocation et reprise en mémoire et sur stockage temporaire ; aucune qualification mTLS réelle n’est acquise.

Les champs `version` des catalogues, ordres et résultats utilisent exclusivement la `ProductVersion` MSI canonique à trois composantes (`0.1.2`, `0.1.3`). Les libellés de livraison tels que `0.1.0-rc.2` ne sont pas des versions MSI valides dans ce contrat.
