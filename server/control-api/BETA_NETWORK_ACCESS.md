# Contrat réseau BETA — API source

L'API décrit un catalogue et des autorisations administratives. Elle n'applique pas les routes, ne publie pas de grant et ne prouve aucun accès VPN. Le raccordement gateway et l'utilisation future de la clé CNG ECDSA `NetworkAccessSigning` sont hors de ce composant ; aucune clé n'est créée ni ouverte ici.

## Stockage

Configurer explicitement `NetworkAccess:RootPath` (variable d'environnement .NET `NetworkAccess__RootPath`) vers un répertoire local Windows existant, protégé pour le service et les administrateurs selon les contrôles `UpdateStorageProtection`. Aucun chemin ni mode LAB n'est activé implicitement. Une racine absente, non fiable, verrouillée ou un journal incohérent rend l'API indisponible (503). Le journal est réécrit atomiquement, conserve les opérations et leur motif haché, et sa révision augmente à chaque mutation. Le fichier de verrou est conservé ; un journal manquant après son initialisation est refusé. Ne pas supprimer ni restaurer isolément les fichiers de ce stockage : une restauration ancienne simultanée de tous les fichiers n'est pas détectable sans témoin anti-retour externe.

## Contrat Web

`GET /api/v1/network-access/configuration` : administrateur et auditeur, réponse JSON :

```json
{"revision":0,"networks":[],"profiles":[],"assignments":[],"status":"unavailable_unconfigured"}
```

Ce contenu vide est l'état initial, sans profil ni réseau prédéfini. Une configuration écrite porte `status: "configured_not_applied"`. Si le stockage est indisponible, HTTP 503 et `status: "unavailable_unconfigured"` lorsque la racine n'a pas pu être ouverte. La réponse contient `ETag: "<revision>"`.

`PUT /api/v1/network-access/configuration` : administrateur uniquement, remplace le catalogue complet. Corps JSON `{ "revision": N, "networks": [...], "profiles": [...], "assignments": [...] }`, où `revision` est la révision attendue ; `If-Match: "N"` est facultatif et doit correspondre au corps. En-têtes obligatoires `Idempotency-Key` (GUID) et `X-Action-Reason` (3 à 200 caractères). Une nouvelle écriture renvoie HTTP 200 et la configuration avec révision `N+1` ; un rejeu identique renvoie le résultat initial, un conflit de révision ou de rejeu HTTP 409, une entrée invalide HTTP 400. Authentification, sessions et CSRF suivent les règles existantes de l'API.

- Réseau : `{ "id": "identifiant", "name": "nom", "vlanId": 123, "prefixIPv4": "<préfixe IPv4 privé canonique>" }`.
- Profil : `{ "id": "identifiant", "name": "nom", "allNetworks": false, "networkIds": ["identifiant"] }`. Si `allNetworks` vaut `true`, `networkIds` doit être vide : la résolution inclut alors le catalogue validé de la révision courante, jamais Internet.
- Affectation : `{ "clientId": "identifiant", "certificateSha256": "<64 caractères hexadécimaux>", "profileId": "identifiant" }`. Un client et un certificat ne peuvent chacun figurer que dans une affectation.

Les identifiants sont composés de lettres ASCII, chiffres, tirets et soulignés (1 à 64 caractères). Les noms sont non vides, sans caractères de contrôle et limités à 128 caractères. VLAN entre 1 et 4094, uniques ; réseaux privés RFC 1918 strictement canoniques et sans recouvrement. Les références manquantes et doublons sont refusés. Aucun réseau n'est préchargé : l'opérateur configure explicitement ses données vérifiées.

`GET /api/v1/network-access/effective?clientId=...` : administrateur uniquement. Réponse `{ "revision": N, "status": "configured_not_applied", "prefixes": [...] }` pour une affectation ; sinon `status: "denied"` et tableau vide. Cette prévisualisation ne vérifie pas un certificat présenté et n'est pas une décision d'admission.

La future gateway doit authentifier le certificat puis appeler `NetworkAccessStore.Resolve(clientId, certificateSha256, now)` : la décision lie les deux identités et une révision instantanée ; absence d'affectation ou identité divergente produit `denied` et aucun préfixe. Le paramètre temporel est réservé au futur contrat : aucune durée de validité ou révocation de certificat n'est affirmée par ce stockage. Les erreurs de lecture doivent être traitées comme un refus par l'appelant.

## Vérification

`NetworkAccessStoreTests.Run()` contient des fixtures pour le refus par défaut, les rôles au niveau du stockage, les identités croisées, les préfixes, la révision, les rejeux et la persistance. Ces tests ne constituent pas une preuve d'application par gateway. Selon le périmètre de la mission, aucun build ni lancement de tests n'a été effectué ; le fichier de tests n'est pas encore branché au lanceur existant, situé hors périmètre.
