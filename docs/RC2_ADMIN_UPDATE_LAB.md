# Préparation du catalogue de mises à jour — RC2 LAB_ONLY

État : **intégration locale partielle**, pas de RC2 qualifiée. L'API administrative fournit des routes authentifiées de stockage, approbation, publication explicite et planification ciblée lorsque le stockage est injecté. Le stockage reste désactivé par défaut ; son activation explicite et ses prérequis figurent dans `server/control-api/DEMARRAGE_UPDATE_LAB.md`. Les routes renvoient 503 sans stockage. La console utilise ces routes ; elle affiche la quarantaine, les cibles non vérifiées et, si le journal est accessible, les résultats déclarés. Le code de remise machine est raccordé au magasin, mais son listener reste fermé par défaut et n'a pas été qualifié sur une connexion mTLS native.

## Contrat préparatoire

`UpdateAuthority` construit et vérifie une enveloppe contenant les octets JSON du catalogue et sa signature ECDSA P-256 / SHA-256, au format IEEE P1363. Les champs signés comprennent l'organisation, une révision positive, une date d'expiration et les métadonnées de chaque paquet. Chaque paquet porte un numéro de séquence, une taille bornée, un condensat SHA-256, une signature détachée ECDSA P-256 sur ce condensat et un état de révocation. Les clés de catalogue et de paquet sont fournies par l'appelant ; aucune clé privée n'est incluse.

La lecture du paquet est bornée et sa taille, son condensat et sa signature sont vérifiés. Le calcul de déploiement accepte uniquement les clients explicitement listés, après la date prévue et suivant des lots espacés. Il refuse une version révoquée ou dont la séquence ne dépasse pas celle qui lui est transmise. Ces fonctions ne gèrent ni les clés ni l'état durable : l'appelant doit établir la confiance et ne transmettre que les catalogues vérifiés et des séquences de version authentiques.

Un adaptateur produit un ordre ciblé signé compatible avec la bibliothèque cliente à partir d'un catalogue et d'un plan fournis par l'appelant. Un test local vérifie les octets échangés et la signature du paquet avec les deux bibliothèques. Cette opération ne publie rien et ne vérifie pas elle-même l'identité du poste. La version utilisée pour les catalogues, ordres et résultats est la `ProductVersion` MSI canonique à trois composantes, par exemple `0.1.2` ou `0.1.3` ; le libellé RC reste une information de livraison distincte.

Le contrôle de révision prend une borne fournie par l'appelant. Le magasin et le journal machine conservent durablement les événements, leurs liaisons et les séquences d'ordre ; les chemins de lecture refusent un état modifié hors processus. La vérification cryptographique seule ne prouve pas que le fichier est un MSI valide ni que sa signature Authenticode est approuvée. Les tests de remise utilisent des octets de fixture et un double Authenticode positif, pas un installateur.

## Travail restant avant activation

- Compléter le protocole commun avec le service Windows, les racines de confiance, la rotation et la révocation des clés ainsi que la validation Authenticode et des propriétés MSI.
- Qualifier sur Windows DEV l'émission et la remise d'un ordre réel, avec stockage protégé, signataire d'ordre, paquet publié et identité machine autorisée.
- Qualifier le point d'accès machine mTLS et le service client sur une connexion native, y compris la réponse `204`, les résultats authentifiés et la reprise après coupure.
- Traiter l'installation exclusive, la session VPN active, les contrôles de santé et le retour arrière ; qualifier l'ensemble sur les VM DEV explicitement identifiées.

## Vérifications

`dotnet run --project server/control-api/Kermaria.ControlApi.IntegrationTests -c Release` inclut les tests du contrat : clés incorrectes, altération, troncature, expiration, révocation, organisation, révision, ciblage et lots. La suite inclut aussi les tests HTTP préexistants de l'API. `dotnet build server/control-api/Kermaria.ControlApi/Kermaria.ControlApi.csproj -c Release -warnaserror` compile l'API. Aucun test de distribution réseau, installation MSI ou VM n'est revendiqué.

La route `/machine/v1/updates/poll` vérifie le certificat client par mTLS et son association unique à un enrôlement appliqué. Elle remet un ordre signé et journalisé lorsque toutes les conditions sont réunies ; `204` indique un client authentifié sans ordre éligible. Une route machine distincte remet le paquet publié après revalidation. Les conditions et limites figurent dans `server/control-api/MACHINE_UPDATE_DELIVERY_LAB.md`. Aucune connexion mTLS réelle n'a été testée pour ces routes. Le test navigateur de la nouvelle page n'a pas pu démarrer : lancement Chromium `spawn UNKNOWN`.

Un test local optionnel accepte `KVP_TEST_MSI_PATH` et `KVP_TEST_MSI_SHA256` : il relit le MSI, vérifie son empreinte et une signature ECDSA éphémère créée pour le test. Le candidat intégré `1687caf3a07d8b34fb5806b06f0fa91755f449e52c78f5a472970ad2725fdc85` a été vérifié ainsi. La signature ECDSA de test ne constitue pas une signature de livraison. Windows signale la racine Authenticode non approuvée sur cet hôte ; aucune installation ni validation positive Authenticode n’est revendiquée.

La route `POST /machine/v1/updates/results` contrôle l’identité mTLS ; elle exige une politique d’autorisation machine signée et non expirée, indépendante du tunnel ; en son absence elle répond 503. Elle acquitte un résultat seulement si le journal durable contient déjà un ordre correspondant. Le code d'émission est raccordé localement ; aucun cycle réseau machine complet n'est qualifié. Le contrat exact est décrit dans `server/control-api/MACHINE_UPDATE_DELIVERY_LAB.md`.

`GET /machine/v1/updates/catalog` est préparée pour exposer l’enveloppe courante signée, et exige une politique d’autorisation machine signée et non expirée, indépendante du tunnel. Les tests locaux couvrent l’accès au catalogue signé, son expiration et l’isolation des organisations dans le stockage ; le trajet mTLS n’a pas été testé. Le client doit encore vérifier directement ce catalogue et son lien avec le paquet.

La politique machine signée lie organisation, identifiant de poste et empreinte du certificat pour quinze minutes au maximum. Sa révision est durable et monotone ; une nouvelle révision peut retirer une autorisation. Le serveur doit être alimenté en politiques signées et disposer d’une horloge fiable. La restauration privilégiée du stockage, la disponibilité de l’autorité et la qualification mTLS restent ouvertes.

Avec les mêmes variables optionnelles, le test de stockage a aussi enregistré le MSI intégré dans un magasin temporaire avec catalogue et signature ECDSA éphémères, puis vérifié la quarantaine et la réouverture du magasin. La signature Authenticode et les clés de livraison ne sont pas qualifiées par cet essai.

Le 7 novembre, le magasin admin DEV a été initialisé avec une clé de métadonnées P-256 non-CA et non exportable. La commande combinant signature des métadonnées, dépôt du MSI et approbation locale a été refusée avant exécution par le contrôle `blocked by policy`, sans motif détaillé ; elle n’a pas été reformulée. L’état observé après refus est : aucun catalogue, aucun paquet, aucun plan ; listener machine désactivé. Voir `server/control-api/DEV_SERVER_DEPLOYMENT_20261107.md`.
