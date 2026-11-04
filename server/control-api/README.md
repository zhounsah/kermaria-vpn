# API d'administration — LAB_ONLY

Ce prototype ASP.NET Core écoute uniquement sur la boucle IPv4 locale. Il garde des hubs **simulés** distincts des observations du moteur VPN. Un canal local optionnel lit l’état réel du moteur et, en phase 5, peut commander la création bornée d'un hub L2 vide. Sans réponse moteur valide, l'état est `unavailable`. Le contrat est [OpenAPI v1](../../contracts/openapi/lab-v1.yaml).

## Démarrage en laboratoire

Avec .NET SDK 10, dans un terminal PowerShell local :

```powershell
$env:KVPN_LAB_ADMIN_TOKEN = [Convert]::ToBase64String([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
$env:KVPN_LAB_AUDITOR_TOKEN = [Convert]::ToBase64String([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
$env:KVPN_LAB_ORGANIZATION = 'organisation-lab'
$env:KVPN_LAB_AUDIT_PATH = Join-Path $env:TEMP 'kermaria-lab-audit.jsonl'
$env:KVPN_LAB_PORT = '5088'
$env:KVPN_LAB_WEB_ORIGIN = 'http://127.0.0.1:5173'
dotnet run --project server/control-api/Kermaria.ControlApi --no-launch-profile
```

Le serveur refuse de démarrer si les jetons d'identité sont absents, identiques, ne sont pas des valeurs Base64 canoniques de 32 octets ou présentent moins de 16 octets distincts, si l'identifiant d'organisation ou le chemin d'audit est absent, ou si l'origine Web configurée est invalide. Ce contrôle écarte des valeurs manifestement faibles et ne prouve pas leur caractère aléatoire : générer les jetons avec un générateur cryptographique comme ci-dessus. Sans origine configurée, l'ouverture de session Web est refusée. L'origine doit être exactement une origine HTTP ou HTTPS de `127.0.0.1`, sans chemin ni identifiants. Il ne faut pas copier les jetons dans le dépôt ou les journaux. L'opérateur doit choisir un chemin de laboratoire dont il contrôle les permissions et sauvegardes. Les clés sont configurées uniquement dans l'environnement du processus ; elles ne sont pas une solution de gestion de secrets de production.

Le frontend de développement demande Node.js 24 ou ultérieur. Dans un autre terminal : `cd server/web`, `npm ci`, `npm run dev`, puis ouvrir `http://127.0.0.1:5173/`. Le proxy Vite est limité à l'API locale sur le port 5088. Saisir le jeton de laboratoire dans la console. Le rôle `admin` peut créer un hub fictif et, si le contrôle moteur est configuré, un hub moteur vide ; `auditor` lit les données et le journal sans droit de création. Les autres sections sont indiquées comme non développées. La sélection de l'organisation provient du serveur, pas du navigateur.

## Tests

```powershell
dotnet run --project server/control-api/Kermaria.ControlApi.IntegrationTests --no-launch-profile
cd server/web
npm ci
npm test
npm run build
```

Le programme d'intégration démarre deux instances successives sur des ports locaux temporaires et vérifie les refus d'accès, le contrôle de rôle et d'organisation, les champs non prévus, le corps JSON nul, le type de contenu, le motif, l'idempotence, un rejeu modifié, la persistance après redémarrage et le refus d'un journal corrompu. Les rejets de JSON malformé ou nul et de contenu non JSON sont inscrits dans l'audit par le gestionnaire de l'action. Le journal de test est supprimé à la fin. Les tests frontend vérifient notamment le rejet d'un état moteur inattendu, le refus d'un jeton et les champs de création. Le contrôle navigateur a couvert connexion, création d'un hub fictif, audit, français/anglais et petits écrans.

## Modèle et limites

- Les jetons sont comparés côté serveur, sans valeur par défaut ; l'organisation est fixée par la configuration de l'API. La console échange le jeton contre une session d'administration ; les clients locaux historiques peuvent encore utiliser Bearer sans en-tête `Origin` ni cookie. Création fictive, création réelle d'un hub vide et suppression réelle d'un hub administratif vide sont des commandes distinctes, soumises au rôle admin, à un motif et à une clé d'idempotence UUID.
- Un journal JSONL local est ouvert avec un seul écrivain ; l'enregistrement de l'opération et de son empreinte est vidé sur disque avant mutation. Il permet la reconstruction de l'idempotence après redémarrage et refuse un fichier corrompu. Les quotas sont de 1 024 hubs et 10 000 clés. L'audit ne contient pas les jetons ni le motif en clair.
- L'audit est append-only **dans cette API**, sans protection cryptographique contre l'altération par un administrateur du système. Il n'y a ni rotation, ni protection contre remplissage du disque, ni serveur d'identité, MFA, TLS configuré, gestion de clés, multi-instance ou RBAC complet. Le transport HTTP est réservé à loopback et ne convient pas à un réseau réel.

## Sessions d'administration LAB_ONLY

`POST /api/v1/admin-session/login` échange le jeton administrateur ou auditeur contre une session locale bornée à 15 minutes. Il exige l'origine configurée et l'en-tête `X-KVPN-Login: 1` ; le jeton n'est pas conservé par l'interface après cette requête. Le cookie est `HttpOnly`, `SameSite=Strict`, limité au chemin `/`, et `Secure` lorsque la connexion à l'API est réellement HTTPS. La session et son jeton CSRF aléatoires sont conservés uniquement en mémoire serveur ; le cookie est stocké sous forme hachée. `GET /api/v1/admin-session` permet de reprendre le jeton CSRF au rechargement. `POST /api/v1/admin-session/logout` révoque immédiatement la session ; le redémarrage de l'API révoque toutes les sessions. Les mutations par cookie exigent le jeton `X-KVPN-CSRF` et une origine exacte. Les droits et l'organisation restent fixés par le principal serveur et les actions sont auditées. Aucun secret de session n'est écrit dans l'audit.

L'origine HTTPS exige une requête effectivement reçue en HTTPS ; les en-têtes `Forwarded` et `X-Forwarded-Proto` ne sont pas utilisés. Kestrel est actuellement configuré en HTTP sur loopback : une origine HTTPS sera donc refusée tant qu'un transport HTTPS direct n'est pas configuré et vérifié. Le proxy Vite de laboratoire utilise HTTP sur loopback. Cette solution ne fournit pas d'identités individuelles, de MFA ni d'isolation contre un processus local compromis ; les deux jetons restent partagés et LAB_ONLY. Les sessions d'administration ne représentent pas des sessions VPN.
- Les seules actions qui modifient le moteur créent ou suppriment un hub L2 **administratif et vide** dans son Fabric en mémoire, avec reconstruction depuis le journal local au redémarrage. Elles ne créent ni port, ni interface réseau, ni bridge. La persistance multi-instance et les garanties d'un plan de contrôle produit restent à concevoir et tester.

## Dépendances et distribution

L'API cible `Microsoft.NET.Sdk.Web` / ASP.NET Core 10, sans paquet NuGet direct supplémentaire ; le programme de tests référence le projet API. La console utilise directement React, React DOM, Lucide React, Vite, TypeScript, le plugin React de Vite et leurs types. Les versions exactes du frontend sont verrouillées dans `server/web/package-lock.json`. Les déclarations de licence des paquets npm sont relevées dans `docs/DEPENDANCES_LICENCES.md` ; les dépendances du runtime .NET, les notices et les obligations de redistribution restent à examiner. Aucune conclusion sur la distribuabilité commerciale n'est tirée de ce prototype.

## Observation du moteur LAB_ONLY

L'API accepte en option `KVPN_LAB_ENGINE_PORT` et `KVPN_LAB_ENGINE_TOKEN` (au moins 32 caractères, distinct des jetons administrateur et auditeur). Les deux doivent être fournis ensemble. L'API interroge uniquement `127.0.0.1` avec un délai de deux secondes, sans proxy ni redirection, et refuse les réponses supérieures à 256 Kio, les versions inconnues, les réponses mal formées ou d'une autre organisation. Le moteur doit filtrer lui-même l'organisation autorisée. Un échec devient `unavailable` ; les routes de sessions et d'instantané renvoient alors 503, jamais une liste vide présentée comme observation. Les hubs de la route de simulation restent fictifs ; la commande moteur de phase 5 possède une route et un journal distincts.

Le transport HTTP et les secrets d'environnement sont réservés au laboratoire : l'isolation des comptes locaux, TLS, gestion et rotation des secrets, permissions d'organisation et audit résistant aux altérations restent à qualifier avant tout emploi réel. Le jeton partagé n'établit pas à lui seul une isolation forte entre processus locaux.

## Vues moteur et permissions — phase 4

`GET /api/v1/engine/hubs`, `/api/v1/engine/ports`, `/api/v1/sessions` et `/api/v1/engine/statistics` lisent l'instantané courant authentifié du moteur. La réponse indique l'organisation choisie par le serveur et sa source. Les comptes sont des valeurs instantanées calculées sur un seul instantané : ils ne mesurent ni trames, ni débit, ni erreurs. Les appels séparés peuvent observer des instants différents ; pour une vue cohérente complète, utiliser `/api/v1/engine/status`. Un port connecté sans session correspondante invalide l'instantané. Un moteur indisponible, un refus, une réponse incohérente ou d'une autre organisation renvoie 503 et aucune liste vide fictive.

La matrice locale autorise `admin` et `auditor` à observer ; seul `admin` dispose de `simulate.hub.create`, `engine.hub.create`, `engine.hub.delete` et `engine.session.disconnect`. Tout rôle ou permission inconnu est refusé. Les demandes sont auditées et les commandes conservent motif, idempotence persistante et refus des replays modifiés. L'identité, la permission et l'organisation proviennent du serveur, jamais du corps de la requête. Cette matrice de jetons fixes reste un prototype LAB_ONLY, non un système d'identités multi-organisations de production.

`GET /api/v1/capabilities` retourne le rôle, l'organisation et les permissions calculées à partir de cette même matrice côté serveur. Les indicateurs `engineReadConfigured` et `engineControlConfigured` indiquent seulement la présence de configuration, indépendamment du rôle et de l'état du moteur ; ils ne prouvent ni connectivité ni droit de commande. Chaque action revérifie son autorisation. Cette route authentifiée et auditée prépare un affichage cohérent des droits, mais n'accorde aucun privilège au service Windows. Les sous-compteurs `rateLimited` et `macFlaps` supérieurs à `dropped` rendent l'instantané invalide et entraînent 503 ; ils ne représentent pas l'ensemble des erreurs réseau.

## Création réelle d’un hub vide — LAB_ONLY

La console propose désormais « Créer un hub moteur vide ». `POST /api/v1/engine/hubs` exige rôle administrateur, motif et clé UUID. L’API inscrit et synchronise une intention d’audit avant de transmettre la commande ; le moteur contrôle un jeton de commande distinct, fixe l’organisation autorisée et synchronise son journal avant création effective dans le Fabric. La même clé et la même demande reprennent le résultat, un contenu modifié est refusé (409). En cas d’incertitude ou de réponse 503, conserver les champs du formulaire et réessayer : la même clé est réutilisée tant que le formulaire reste ouvert. Après fermeture ou rechargement du navigateur, la clé n’est pas conservée.

Le moteur exige `KVPN_LAB_CONTROL_TOKEN`, `KVPN_LAB_CONTROL_ORGANIZATION`, `KVPN_LAB_CONTROL_JOURNAL` ; l’API reçoit le même jeton via `KVPN_LAB_CONTROL_TOKEN`, distinct des jetons de lecture et d’administration. Le contrôle utilise la même écoute loopback que l’observation ; sans configuration complète, la commande est indisponible. Au démarrage, le moteur verrouille, vérifie et rejoue le journal avant READY ; un journal tronqué ou incohérent bloque le démarrage. Les noms de hubs et motifs ne sont pas écrits en clair dans ce journal ; le condensat de la demande est conservé. Pour une déconnexion, le port et la génération cible sont aussi inscrits pour audit. Le journal local chaîné détecte les corruptions accidentelles mais n’empêche pas une modification, suppression ou restauration par un administrateur privilégié ; prévoir permissions et sauvegardes. Il est limité à 256 hubs et 10 000 opérations. Son stockage n’est implémenté que sous Unix. L’audit et les jetons restent locaux et ne constituent pas un RBAC ou une authentification de production.

Le journal de contrôle est la source des hubs créés par l’administrateur ; la politique Ed25519 demeure la source exclusive des certificats, ports et ACL. Un hub créé est vide : il ne donne aucun accès, ne crée aucune interface physique ni bridge. Une révision signée qui revendique son identifiant est refusée avant persistance ; une migration ou promotion explicite reste à concevoir. La création simulée précédente reste disponible sous son libellé explicite et n’agit pas sur le moteur. La suppression phase 6 exige que le hub soit présent dans le journal administratif et sans port ; un hub signé ou non vide donne 409. Son rejeu idempotent confirme le résultat **historique**. Voir [la preuve Web](../../lab/evidence/phase6-admin-suppression/README.md). Les changements de ports et d’ACL par l’API restent non développés.


## Déconnexion d'une session LAB_ONLY

`GET /api/v1/engine/session-targets` expose les générations actives au seul administrateur. `POST /api/v1/engine/sessions/disconnect` exige `hubId`, `portId`, `generation`, un motif et une clé d'idempotence. L'intention est auditée avant l'appel moteur ; celui-ci ferme la connexion correspondant exactement à la génération et purge le port FDB. Une ancienne génération donne 409 avec une nouvelle clé. Reprendre une requête identique avec la même clé confirme son résultat historique, y compris après redémarrage, sans agir sur une reconnexion. Les clés de l'interface restent en mémoire tant que le formulaire demeure ouvert ; un rechargement les perd. Les limites du journal et la [preuve de laboratoire](../../lab/evidence/phase7-admin-disconnect/README.md) sont décrites dans l'ADR 009.

## Console et droits affichés

La console charge les capacités authentifiées avec les données de la même organisation et affiche le rôle retourné. Elle désactive les actions absentes des permissions et les commandes moteur si son contrôle n’est pas configuré ; une réponse de capacités invalide ou d’une autre organisation ferme le tableau de bord. La configuration ne prouve pas que le moteur est joignable. Les contrôles du navigateur facilitent seulement l’utilisation : l’API et le moteur restent responsables de vérifier chaque requête et de l’auditer.

## Enrôlement de laboratoire — Sprint 11.1

`POST /api/v1/enrollments` exige un principal administrateur, `Idempotency-Key` UUID et `X-Action-Reason` (3 à 200 caractères). L'organisation est issue du principal ; les champs supplémentaires sont refusés. Corps : `hubId`, `portId`, `vlanId` (1 à 4094), `clientId`, `mac` (hexadécimal minuscule séparé par `:`), `certificateThumbprint` (SHA-256 DER en hexadécimal minuscule), `certificateDerBase64` (certificat X.509 DER public uniquement) et `acl` (liste obligatoire de règles directionnelles `{fromPort,toPort}`, chacune impliquant le port enrôlé). Aucun certificat privé ou PFX n'est accepté.

Une ACL `[]` est transmise comme proposition de premier port isolé uniquement ; le moteur doit vérifier qu'il s'agit d'un hub administratif vide avec VLAN explicite. Le refus moteur est transmis sans modification. L'API refuse une réponse `signed` ou `applied` à la proposition d'ACL vide : seule la confirmation distincte peut retourner `applied` après vérification de la politique par le moteur. L'absence du champ `acl` reste invalide. Avec la version Rust présente à la base de cette branche, l'ACL vide est encore refusée ; l'interopérabilité nécessite l'intégration de la version Rust correspondante.

L'intention et l'empreinte de la demande sont écrites et synchronisées dans le journal avant transmission ; une clé existante avec charge différente est rejetée, y compris après redémarrage. Une reprise identique réutilise la clé auprès du moteur, qui doit assurer lui-même l'idempotence de l'effet. Le motif est transmis uniquement sous forme `reasonHash` SHA-256. L'appel interne authentifié loopback `POST /internal/v1/enrollments` reçoit les mêmes champs, plus `organization`, `idempotencyKey`, `reasonHash`. Réponse attendue : `mode`, `organization`, `clientId`, `state` (`requested`, `signed`, `applied`), `revision` non négative (positive dès `signed`). Un HTTP 202 conserve l’état `requested` ou `signed` et ne peut pas confirmer `applied`. Une réponse incohérente ou un moteur absent donne 503. L'état `connected` est uniquement lu dans l'instantané moteur des sessions.

Le formulaire Web reste LAB_ONLY et demande explicitement le certificat public, le VLAN et les règles. Les tests HTTP utilisent un faux moteur local ; ils ne démontrent ni l'application d'une politique signée réelle ni une connexion Windows. L'interopérabilité avec le moteur d'enrôlement et l'autorité de signature reste à vérifier après intégration.

## Limites de la consultation et du manifeste

Les deux jetons statiques `admin` et `auditor` configurés dans l'environnement ne constituent qu'un contrôle de rôles LAB_ONLY : pas d'identités individuelles, de MFA ni d'isolation multi-tenant de production. Ils ne doivent pas être utilisés comme système d'identité de production.

`GET /api/v1/enrollments` est accessible aux rôles autorisés à observer (administrateur et auditeur), limité à l'organisation du principal et sans cache. Il restitue les intentions conservées dans le journal durable : identifiant client, hub, port, dernier état de la commande (`requested`, `signed`, `applied`), révision et date. `requested` indique une intention enregistrée ; `signed` et `applied` sont les dernières réponses validées du moteur, datées et historiques, et ne prouvent pas que la politique reste actuellement appliquée. La lecture ne contient ni certificat DER, ni clé, ni jeton. Les anciennes intentions dont le journal ne comporte pas hub et port sont absentes jusqu'au rejeu ou à la confirmation de la même commande, qui indexe ces références sans modifier l'idempotence.

La liste contient aussi `engineState` et, pour chaque port, `portSession` : `connected` uniquement si l'instantané moteur authentifié contient cette session et ce port connecté, `not_observed` si aucun n'y apparaît, `unavailable` si l'instantané manque ou est invalide. `clientSession` indique `connected` uniquement lorsque le port est observé, que la session effective de la même organisation et du même hub/port porte une empreinte SHA-256 hexadécimale minuscule identique à celle de l'intention durable, et que sa génération figure dans les cibles actives. Une identité absente, mal formée, ambiguë, une génération différente ou une lecture indisponible donne `unavailable` ; une identité différente donne `not_observed`. Plusieurs intentions peuvent référencer un même port : si plusieurs clients distincts revendiquent la même empreinte sur ce port, aucune attribution n'est faite. Ces lectures successives restent des observations ponctuelles, susceptibles d'être périmées immédiatement après leur collecte.

L'empreinte publique est conservée dans le journal d'intention pour la jointure ; le certificat DER n'est présent ni dans la liste ni dans l'audit. Les anciennes entrées sans empreinte restent indisponibles pour la jointure jusqu'au rejeu ou à la confirmation de la même commande. L'API attend l'empreinte authentifiée dans `GET /internal/v1/effective-sessions` : la version Rust actuellement présente sur cette branche ne l'émet pas, donc elle ne peut attribuer de client connecté. L'interface affiche séparément l'historique, le port et le client. Le formulaire permet une nouvelle vérification de la demande après approbation ; un manifeste public peut être exporté uniquement après confirmation `applied`, puis une seconde confirmation de la même révision immédiatement avant export. Le service Windows doit encore valider le manifeste, les certificats et le binding local. Aucune clé privée n'est générée ou exportée.

L'API refuse les VLAN hors 1–4094. Le moteur doit aussi comparer ce VLAN au VLAN non ambigu de la politique signée ; cette validation et le circuit complet restent à vérifier après intégration du chantier Rust.

## Confirmation et export du profil LAB_ONLY


`POST /api/v1/enrollments/confirm` reprend le corps de l'enrôlement initial, la même clé UUID et le même motif. L'API refuse une intention inconnue ou modifiée, synchronise l'audit, puis interroge `POST /internal/v1/enrollments/apply` avec le corps interne initial. Seul un HTTP 200 `applied` du même client et de la même organisation, avec révision positive, est accepté. La confirmation ne signe aucune politique. Un refus moteur tel que 409 est transmis et un endpoint indisponible donne 503.

L'interface conserve la demande, son motif et sa clé dans la mémoire de l'onglet après réception ; un rechargement les efface. Après confirmation, l'administrateur saisit les paramètres publics de la machine, son SID et la CA. `POST /api/v1/enrollments/validate-ca`, réservé à l'admin, valide le DER public, les contraintes CA et la période de validité ; il retourne uniquement l'empreinte SHA-256. Le navigateur vérifie les valeurs fournies, les adresses loopback ou 198.18/15, redemande la confirmation de la même révision et produit le JSON public version 2. Le nom TLS, l'endpoint, le SID, le LUID et la CA sont fournis par l'administrateur et ne sont pas attestés par le moteur ; ils doivent être vérifiés avec la machine et le laboratoire. La clé privée doit déjà exister sur la machine. Une confirmation est une observation ponctuelle ; une révocation ou une nouvelle révision peut intervenir après export. Le service Windows doit appliquer ses propres contrôles.

Les tests de confirmation utilisent un faux moteur local ; la vérification réelle de la politique, son expiration, l'import du manifeste et une session WPF restent à démontrer sur les composants intégrés et en laboratoire.

La validation de CA inscrit une tentative et un résultat borné (`valid`, `forbidden`, `invalid_content_type`, `invalid_json`, `invalid_certificate`) dans le journal synchronisé, sans certificat, empreinte ou jeton. Si l'audit échoue avant le traitement ou avant la réponse, la validation renvoie 503.

## Lecture de l'autorisation L3 effective

`GET /api/v1/engine/effective-l3` est réservé à l'administrateur et exige `hubId`, `portId`, `certificateSha256`, `revision` et `generation`. L'API prend l'organisation de l'identité serveur, interroge le moteur par son canal loopback avec le jeton de contrôle et vérifie le cadrage, les identifiants et le SHA-256 des octets de politique renvoyés. Le moteur ne répond que pour une session mTLS admise et une révision signée effectivement chargée. Un auditeur reçoit 403, une entrée malformée 400, une preuve indisponible 503. La réponse contient la politique et sa signature **publiques**, sans clé privée.

### Lecture machine L3 LAB_ONLY

Ce listener est désactivé sans configuration explicite. En laboratoire isolé uniquement, renseigner `KVPN_LAB_MACHINE_ENDPOINT=LAB_ONLY`, `KVPN_LAB_MACHINE_ADDRESSES` (une ou les deux adresses `198.18.10.1,198.18.20.1`), `KVPN_LAB_MACHINE_PORT` (même numéro que le port UDP QUIC), `KVPN_LAB_MACHINE_SERVER_CERT_SHA256` et `KVPN_LAB_MACHINE_CA_SHA256` (SHA-256 DER hexadécimal minuscule). Le contrôle moteur et son jeton interne doivent aussi être configurés. Les empreintes sont publiques : aucun secret ni PFX dans ces variables.

Le certificat serveur avec clé privée est chargé de `LocalMachine\\My`, la CA épinglée de `LocalMachine\\Root`. Le certificat serveur doit couvrir les adresses configurées en SAN IP et avoir l'EKU serveur ; la chaîne, les dates et la révocation sont vérifiées au démarrage. Kestrel écoute uniquement les adresses indiquées en TLS 1.3 avec certificat client obligatoire. La chaîne client est vérifiée contre la CA épinglée, avec EKU client et révocation en ligne ; la recherche d'émetteurs par téléchargement AIA est désactivée. Les intermédiaires nécessaires doivent donc être disponibles localement ou présentés dans la chaîne. Un certificat absent, une chaîne non vérifiable ou une révocation inconnue sont refusés.

`GET /machine/v1/effective-l3?hubId=...&portId=...&generation=...` est uniquement disponible sur ce listener ; aucune route d'administration n'y est exposée. Aucun jeton, cookie ou origine navigateur n'est accepté. L'API calcule l'empreinte du certificat client issu de TLS, vérifie l'unicité de sa session moteur admise et sa génération, prend la révision de l'instantané moteur puis demande le droit effectif au moteur. Celui-ci vérifie à nouveau identité, génération, révision et validité sous son verrou. L'audit enregistre la tentative et son résultat, sans certificat, empreinte ni jeton. Les échecs de négociation TLS surviennent avant le pipeline HTTP et ne produisent pas cet audit applicatif.

Les tests actuels vérifient la configuration, l'isolement du chemin sur loopback et les refus de certificat, génération, révision et organisation **avec un moteur simulé**. Aucun listener mTLS privé, magasin de certificats machine, CRL ou parcours natif complet n'a été testé par cette livraison. La chaîne Windows dépend du cache et de la disponibilité des informations de révocation ; un état indisponible est un refus et ne constitue pas une validation native.

Ce proxy est une lecture administrative LAB_ONLY. Son écoute reste sur `127.0.0.1` et son jeton administratif ne doit pas être installé dans le service Windows. Il ne constitue pas à lui seul un canal authentifié vers la VM ni une permission d'appliquer routes ou DNS ; le service doit vérifier indépendamment l'autorisation effective avant tout effet OS.
