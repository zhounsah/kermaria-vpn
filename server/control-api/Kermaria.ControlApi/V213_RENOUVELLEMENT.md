# Renouvellement updater V2-13 — contrat source

Cette implémentation n'est pas déployée. Les essais locaux utilisent des clés éphémères et des doubles ; ils ne prouvent ni TLS natif ni communication entre VM.

## Configuration candidate

Le service Windows utilise `--service-candidate --config <chemin absolu vers service.json>`. L'initialisation du stockage utilise `--initialize-update-store-candidate --config <même chemin>`. Le fichier, ses répertoires, le dossier `audit` et `updateRoot` doivent être protégés par les ACL attendues par l'API. L'initialisation crée ou conserve `audit/api-audit.jsonl`, ouvre le journal d'enrôlement et initialise l'inventaire ; elle écrit une intention et un résultat dans l'audit, sans démarrer de listener. Le nom SCM est `KermariaVpnControlApiCandidate`. Une initialisation interrompue peut laisser des fichiers partiels : inspecter l'audit et l'état avant toute reprise.

`service.json` utilise le schéma `kermaria-control-service-v1`, `mode: PREPRODUCTION_CANDIDATE`, `organization`, `port`, les jetons administrateur et auditeur existants, `enableUpdateStore: true`, `updateRoot` absolu et l'objet `machine` (`mode`, `addresses`, `port`, `serverCertificateSha256`, `rootCertificateSha256`, `freshCrlUrl`, `freshCrlStateDirectory`). Adresses et ports sont fournis par l'installateur ; aucune IP n'est activée par défaut. Le listener machine accepte uniquement des adresses IPv4 privées ou de benchmark explicitement indiquées. La chaîne serveur doit être valide, avec EKU serveur et SAN IP correspondant à chaque adresse. Les champs CRL sont obligatoires pour le profil candidat ; l'URL HTTP doit correspondre exactement au CDP et le dossier d'état doit exister avec des ACL contrôlées. À chaque requête machine, les certificats serveur et client passent une vérification CRL fraîche avant admission ; l'approbation d'enrôlement vérifie aussi le certificat candidat. Le cache Windows seul ne constitue jamais un contrôle frais.

Dans `updateRoot/update-config.json`, utiliser le schéma `kermaria-update-store-v1`, le même mode et la même organisation, les clés publiques `catalogPublicKey` et `packagePublicKey` P-256, `authenticodeSignerSha256`, `orderSignerCertificateSha256` et `enableRenewal: true`. Le certificat de métadonnées doit exister dans `LocalMachine/My`, avoir une clé P-256 CNG machine non exportable et correspondre exactement à `catalogPublicKey`. Aucune CA n'est créée par ce code.

L'identité d'enrôlement candidate exige un unique SAN URI `urn:kermaria:update:PREPRODUCTION_CANDIDATE:<organisation>:<clientId>`, une clé P-256 et le seul EKU client TLS. La chaîne et la révocation sont vérifiées par le listener ; l'identité doit aussi être approuvée dans le registre updater de la même organisation. Le profil LAB_ONLY et ses SAN restent distincts.

## Mandat et renouvellement

L'administrateur envoie à `POST /api/v1/updates/renewal-mandates` un objet JSON comportant `mandateId` UUID, `organization`, `expiresAt` (au plus 30 jours), `clients` (objets `clientId`, `certificateSha256` minuscule) et `groups` (objets `id`, `clients`). Fournir `Idempotency-Key` UUID et `X-Action-Reason`, ainsi que l'authentification et, pour une session navigateur, les protections CSRF existantes. Un seul mandat actif est accepté par organisation. Pour le remplacer, révoquer le précédent avec `POST /api/v1/updates/renewal-mandates/{mandateId}/revoke`, puis approuver un nouveau mandat avec un nouvel identifiant. Une révocation rend immédiatement indisponible l'autorité serveur issue de ce mandat ; elle ne démontre pas l'annulation d'un ordre déjà délivré au client.

Chaque demande mTLS `POST /machine/v1/updates/renew` contient `requestId` UUID et `challenge` de 32 octets aléatoires en base64 canonique, et utilise le même UUID dans `Idempotency-Key`. La réponse reprend `requestId`, `challenge` et `expiresAt`. Un rejeu identique reprend le résultat durable tant qu'il reste valable ; une collision ou un défi réutilisé pour un autre UUID est refusé. L'ensemble des membres du mandat doit être encore approuvé et non ambigu dans le registre d'enrôlement. L'émission atomique journalise et vérifie une politique machine et une politique de groupes signées ; leur expiration est plafonnée à 14 minutes, à l'expiration du mandat et à celle des certificats enrôlés. Le signataire est rouvert et son pin vérifié à chaque demande.

## Client

À côté de `update-config.json`, l'installateur place un fichier protégé `renewal-config.v1.json` :

```json
{"schema":"kermaria-update-renewal-v1","mode":"PREPRODUCTION_CANDIDATE","organization":"preprod-v213"}
```

Le pipeline du client conserve son profil existant `ACTIVE_CANDIDATE`. L'origine HTTPS et l'identité client proviennent de la configuration updater existante. Le service effectue le renouvellement avant le polling, sans suivre les redirections. Son état local `update-renewal.v1.json` est lié à l'organisation, au mode, à l'origine, au client, au certificat et à la clé de métadonnées, et protégé par les contrôles de répertoire/fichier updater. La requête en attente est conservée avant l'envoi, puis reprise avec son défi après redémarrage. L'échec bloque le polling et déclenche un délai exponentiel borné ; une requête en attente depuis 15 minutes est remplacée. Sans fichier de configuration de renouvellement, le comportement antérieur est conservé.

Le magasin est borné à 32 768 événements et 64 Mio ; les renouvellements consomment ces limites et chaque écriture réenregistre l'instantané entier. Il faut surveiller sa capacité et prévoir une stratégie de conservation et de montée en charge avant toute exploitation prolongée. Les essais actuels ne qualifient ni les ACL positives réelles, ni CNG, ni SCM, ni CRL, ni mTLS de bout en bout. Les événements de renouvellement ne sont pas lisibles par un binaire antérieur à V2-13 : conserver une sauvegarde et une procédure de retour arrière du stockage avant activation.

# V213 — clôture administrative d’un ordre updater

Après récupération manuelle documentée, un administrateur peut demander `POST /api/v1/updates/orders/{deploymentId}/close` avec les en-têtes habituels `Idempotency-Key` (GUID) et `X-Action-Reason`, et le JSON `{"clientId":"…","recoveryEvidenceSha256":"…"}` (SHA-256 hexadécimal du justificatif conservé hors de l’API). L’ordre doit appartenir exactement à l’organisation et au client, être expiré et ne porter aucun résultat machine. Les requêtes non autorisées, incohérentes ou rejouées avec des paramètres différents sont refusées.

L’événement durable `closed` conserve le lien à l’ordre, l’opérateur, la clé d’idempotence et les empreintes du justificatif et du motif. L’audit habituel conserve intention et issue. La réponse et `GET /api/v1/updates/orders/closures` indiquent `manual_review_closed` ; `/updates/results` reste réservé aux déclarations machine. Un résultat tardif de cet ordre est refusé. La clôture ne prouve pas une installation et n’interrompt aucun MSI.

Les ordres, séquences et liaisons restent conservés : le paquet clos ne peut pas être réémis, tandis qu’une version supérieure peut recevoir une nouvelle séquence si les autorisations, la signature et la publication restent valides. Aucun fichier de journal ne doit être modifié manuellement. Les anciens binaires ne savent pas relire ce nouveau type d’événement : prévoir un retour arrière compatible avec les données avant déploiement.
