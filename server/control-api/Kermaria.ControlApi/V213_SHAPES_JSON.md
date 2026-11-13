# V2-13 — formes JSON pour l'intégrateur

Contrat de la source locale, sans déploiement ni preuve native. Les chaînes entre chevrons sont des champs à renseigner, pas des valeurs utilisables. Les propriétés inconnues et les doublons sont refusés pour les configurations et les corps administratifs.

## Fichier de service candidat

Chemin absolu fourni à `--service-candidate --config <chemin>` ou `--initialize-update-store-candidate --config <chemin>`. Le répertoire parent contient `audit/api-audit.jsonl` et `audit/api-audit.jsonl.update-enrollments.jsonl` ; le sous-répertoire `audit` doit exister et être protégé avant initialisation. `updateRoot` est un chemin local absolu protégé ; son sous-répertoire `store` doit déjà exister.

```json
{
  "schema": "kermaria-control-service-v1",
  "mode": "PREPRODUCTION_CANDIDATE",
  "organization": "preprod-v213",
  "port": 5090,
  "adminToken": "<32-OCTETS-ALEATOIRES-BASE64-CANONIQUE>",
  "auditorToken": "<AUTRES-32-OCTETS-ALEATOIRES-BASE64-CANONIQUE>",
  "webOrigin": "",
  "enginePort": null,
  "engineToken": "",
  "controlToken": "",
  "enableUpdateStore": true,
  "machine": {
    "mode": "PREPRODUCTION_CANDIDATE",
    "addresses": "10.254.213.1",
    "port": 5443,
    "serverCertificateSha256": "<SHA256-DER-CERT-SERVEUR-MINUSCULE>",
    "rootCertificateSha256": "<SHA256-DER-CA-CLIENT-MINUSCULE>",
    "freshCrlUrl": "http://10.254.213.1:18080/<CRL-PATH>",
    "freshCrlStateDirectory": "C:\\ProgramData\\KermariaVPN\\Candidate\\CrlState"
  },
  "updateEnrollmentRootSha256": "<SHA256-DER-CA-CLIENT-MINUSCULE>",
  "updateRoot": "C:\\ProgramData\\KermariaVPN\\Candidate\\Update"
}
```

Les adresses et ports de cet exemple sont les valeurs proposées, non des valeurs par défaut. `addresses` contient une ou deux IPv4 explicites séparées par une virgule, privées ou de benchmark. L'API administrative écoute sur loopback. Les jetons doivent être distincts, contenir 32 octets et satisfaire le contrôle d'entropie de `LabSettings`. `updateEnrollmentRootSha256` peut être omis ou vide ; s'il est renseigné, il doit être identique à `machine.rootCertificateSha256`. Le fichier des secrets ne doit être lisible que par SYSTEM et Administrateurs. La chaîne TLS, la révocation et les SAN IP sont contrôlés ; la configuration n'installe ni certificat ni CA.

`freshCrlUrl` et `freshCrlStateDirectory` sont obligatoires en `PREPRODUCTION_CANDIDATE` ; ils sont optionnels en `LAB_ONLY` et, s'ils y sont fournis, le même contrôle est activé. L'URL HTTP absolue doit correspondre exactement au seul CDP des certificats serveur et clients ; ceux-ci doivent être directement émis par la CA épinglée, sans intermédiaire. Le répertoire d'état doit déjà exister sur un disque local fixe et satisfaire les contrôles de protection updater. Le checkpoint et son verrou sont `update-client-crl.v1.json` et `update-client-crl.v1.json.lock`. Après une validation TLS classique, chaque requête machine vérifie à nouveau la CRL du certificat serveur et du certificat client avant admission. L'approbation d'un certificat d'enrôlement vérifie aussi sa CRL fraîche. Une CRL indisponible, refusée ou incohérente empêche l'action ; un succès antérieur ou le cache Windows ne suffisent pas. Les changements ici n'attestent pas un contrôle frais du certificat serveur par le client distant.

L'initialisation crée ou conserve sans écraser le journal d'audit, ouvre le registre d'enrôlement, inscrit une intention d'initialisation, crée le stockage, son journal machine et son inventaire, puis inscrit le résultat. Elle ne démarre pas de listener. Les fichiers et répertoires doivent avoir des ACL valides ; une interruption peut laisser une initialisation partielle qui exige inspection avant reprise. Le registre d'enrôlement vide n'est pas une identité préapprouvée.

## Configuration `updateRoot/update-config.json`

```json
{
  "schema": "kermaria-update-store-v1",
  "mode": "PREPRODUCTION_CANDIDATE",
  "organization": "preprod-v213",
  "catalogPublicKey": "<P256-SPKI-DER-BASE64>",
  "packagePublicKey": "<P256-SPKI-DER-BASE64>",
  "authenticodeSignerSha256": "<SHA256-CERT-SIGNATURE-MSI-MINUSCULE>",
  "orderSignerCertificateSha256": "<SHA256-CERT-METADONNEES-MINUSCULE>",
  "enableRenewal": true
}
```

Les SPKI sont encodés en Base64 canonique. Le certificat de métadonnées est épinglé dans `LocalMachine/My` ; sa clé CNG machine non exportable doit correspondre à `catalogPublicKey`. L'empreinte Authenticode est nécessaire à la publication. Le certificat signataire, sa validité et sa clé sont vérifiés à l'ouverture lors d'une émission.

## Enrôlement administratif

Chaque mutation utilise un principal administrateur, un UUID `Idempotency-Key` et un motif `X-Action-Reason` de 3 à 200 caractères ; pour les sessions navigateur, les protections Origin et CSRF existantes s'ajoutent. Ne jamais transmettre de clé privée. L'organisation vient du principal connecté.

`POST /api/v1/updates/enrollments/requests` :

```json
{"clientId":"<CLIENT-ID>","requestId":"<UUID-DEMANDE>","csrDerBase64":"<CSR-PUBLIQUE-DER-BASE64>"}
```

Réponse 201 initiale ou 200 pour rejeu identique :

```json
{"mode":"PREPRODUCTION_CANDIDATE","clientId":"<CLIENT-ID>","requestId":"<UUID-DEMANDE>","status":"pending"}
```

Après émission par la CA autorisée, `POST /api/v1/updates/enrollments/<UUID-DEMANDE>/approve` :

```json
{"certificateDerBase64":"<CERTIFICAT-PUBLIC-DER-BASE64>"}
```

Réponse 201 initiale ou 200 pour rejeu identique : mêmes champs que ci-dessus avec `status: "approved"`. L'identité candidate exige un unique SAN URI `urn:kermaria:update:PREPRODUCTION_CANDIDATE:<organisation>:<clientId>`, une clé P-256 et le seul EKU client TLS. L'API vérifie la clé et le SAN, pas le texte du sujet ; l'émetteur CA applique sa propre politique de sujet. Chaîne, révocation et liaison à la clé de la CSR sont vérifiées à l'approbation. Un refus de la chaîne ou de la révocation reste un refus, sans fabrication d'identité.

`GET /api/v1/updates/enrollments` et `GET /api/v1/updates/enrollments/audit` exposent respectivement les entrées et événements de l'organisation. La révocation utilise `POST /api/v1/updates/enrollments/<UUID-DEMANDE>/revoke` avec `{}` et les mêmes en-têtes de mutation.

## Mandat et renouvellement

`POST /api/v1/updates/renewal-mandates` :

```json
{
  "mandateId": "<UUID-MANDAT>",
  "organization": "preprod-v213",
  "expiresAt": "<DATE-UTC-ISO8601-FUTURE-AU-PLUS-30-JOURS>",
  "clients": [{"clientId":"<CLIENT-ID>","certificateSha256":"<SHA256-DER-CERT-CLIENT-MINUSCULE>"}],
  "groups": [{"id":"<GROUP-ID>","clients":["<CLIENT-ID>"]}]
}
```

Le tableau `groups` peut être vide. Réponse 201 initiale ou 200 pour rejeu identique :

```json
{"mandateId":"<UUID-MANDAT>","status":"approved","expiresAt":"<DATE-UTC-ISO8601>"}
```

`GET /api/v1/updates/renewal-mandates` retourne `status: "absent"` si aucun mandat n'a été enregistré ; sinon il inclut `status` (`approved`, `expired` ou `revoked`), `mandateId`, `expiresAt`, les nombres `clients` et `groups`, `lastIssuedExpiresAt` nullable et `issuance` (`not_observed` ou `recorded_historical`). Révocation : `POST /api/v1/updates/renewal-mandates/<UUID-MANDAT>/revoke`, avec les en-têtes d'administration ; réponse `{"mandateId":"<UUID-MANDAT>","status":"revoked"}`. Un nouveau mandat exige d'abord la révocation de l'ancien.

`POST /machine/v1/updates/renew` est réservé au listener HTTPS mTLS, avec `Idempotency-Key` égal à `requestId` :

```json
{"requestId":"<UUID-DEMANDE>","challenge":"<32-OCTETS-ALEATOIRES-BASE64-CANONIQUE>"}
```

Réponse 200 : `{"requestId":"<UUID-DEMANDE>","challenge":"<MEME-DEFI>","expiresAt":"<DATE-UTC-ISO8601>"}`. Les politiques machine et groupe sont signées côté serveur et stockées atomiquement. L'expiration est bornée à 14 minutes et aux expirations applicables du mandat et des certificats ; le défi et le UUID restent durables pour un rejeu identique. Toute identité révoquée ou ambiguë dans le mandat refuse le renouvellement.

## Client : `renewal-config.v1.json`

```json
{"schema":"kermaria-update-renewal-v1","mode":"PREPRODUCTION_CANDIDATE","organization":"preprod-v213"}
```

Le fichier se situe dans le répertoire protégé du service updater, à côté de `update-config.json`. Le pipeline existant reste `ACTIVE_CANDIDATE`. L'origine HTTPS et les identifiants viennent de `update-config.json`, et l'organisation doit correspondre à `update-pipeline.json`. Le client crée `update-renewal.v1.json` dans le même répertoire : c'est un état interne durable ; l'installateur ne doit pas le préremplir ni l'écraser.

## Client updater : confiance CRL candidate

Dans le `update-config.json` client existant, ajouter `"deploymentScope":"PREPRODUCTION_CANDIDATE"` pour activer le contrôle candidat. La propriété absente conserve le comportement historique. La portée ne modifie pas le mode du pipeline `ACTIVE_CANDIDATE`.

Sous `ProgramData/KermariaVPN/ActiveUpdate`, créer le fichier protégé `candidate-trust.json` :

```json
{
  "schema": "kermaria-candidate-trust-v1",
  "scope": "PREPRODUCTION_CANDIDATE",
  "issuerSha256": "<SHA256-DER-CA-EPINGLEE>",
  "crlUrl": "http://10.254.213.1:18080/<CRL-PATH>",
  "checkpointDirectory": "C:\\ProgramData\\KermariaVPN\\Candidate\\UpdaterCrlState"
}
```

`issuerSha256` identifie exactement une CA du magasin `LocalMachine/Root` ; seule sa partie publique DER est utilisée. L'URL HTTP doit être le CDP exact des certificats serveur et client, émis directement par cette CA. Le dossier de checkpoint local doit déjà exister et respecter les ACL updater ; `updater-crl.v1.json` et son fichier `.lock` sont gérés par le processus et doivent rester distincts de ceux de l'agent VPN et de l'API. Les binaires publiés doivent inclure la dépendance `Kermaria.Crl.dll`.

Avant chaque requête du transport candidat, le certificat client passe une vérification CRL fraîche. Le transport exige également la validation native du nom et de la chaîne du serveur, puis vérifie sa CRL fraîche dans le callback TLS. Le transport candidat désactive la reprise des sessions TLS et la réutilisation des connexions ; les requêtes HTTP/1.1 demandent leur fermeture. Un échec de CRL interdit l'opération ; les tests actuels sont des doubles purs et ne prouvent ni handshake natif, ni comportement réel hors ligne.
