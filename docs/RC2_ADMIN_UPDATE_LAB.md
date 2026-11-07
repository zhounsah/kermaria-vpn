# Préparation du catalogue de mises à jour — RC2 LAB_ONLY

État : **prototype local non raccordé**. Aucune publication ni installation ne peut être déclenchée par cette contribution. La console existante et l'API d'administration ne proposent pas encore les opérations de mise à jour. Ce travail ne fournit pas une RC2 qualifiée.

## Contrat préparatoire

`UpdateAuthority` construit et vérifie une enveloppe contenant les octets JSON du catalogue et sa signature ECDSA P-256 / SHA-256, au format IEEE P1363. Les champs signés comprennent l'organisation, une révision positive, une date d'expiration et les métadonnées de chaque paquet. Chaque paquet porte un numéro de séquence, une taille bornée, un condensat SHA-256, une signature détachée ECDSA P-256 sur ce condensat et un état de révocation. Les clés de catalogue et de paquet sont fournies par l'appelant ; aucune clé privée n'est incluse.

La lecture du paquet est bornée et sa taille, son condensat et sa signature sont vérifiés. Le calcul de déploiement accepte uniquement les clients explicitement listés, après la date prévue et suivant des lots espacés. Il refuse une version révoquée ou dont la séquence ne dépasse pas celle qui lui est transmise. Ces fonctions ne gèrent ni les clés ni l'état durable : l'appelant doit établir la confiance et ne transmettre que les catalogues vérifiés et des séquences de version authentiques.

Un adaptateur produit un ordre ciblé signé compatible avec la bibliothèque cliente à partir d'un catalogue et d'un plan fournis par l'appelant. Un test local vérifie les octets échangés et la signature du paquet avec les deux bibliothèques. Cette opération ne publie rien et ne vérifie pas elle-même l'identité du poste. Les versions d'ordre sont limitées au format numérique accepté par `System.Version` ; les versions de catalogue avec suffixe ne peuvent pas encore être transformées en ordre.

Le contrôle de révision prend une borne fournie par l'appelant. Il ne garantit pas à lui seul l'anti-rejeu : un futur service devra conserver de manière durable et protégée la plus haute révision et l'empreinte associée, refuser une même révision avec un contenu différent et mettre ces valeurs à jour atomiquement. La vérification cryptographique ne prouve pas que le fichier est un MSI valide ni que sa signature Authenticode est approuvée. Les tests utilisent des octets de fixture, pas un installateur.

## Travail restant avant activation

- Compléter le protocole commun avec le service Windows, les racines de confiance, la rotation et la révocation des clés ainsi que la validation Authenticode et des propriétés MSI.
- Ajouter un stockage transactionnel durable pour paquets, catalogues, séquences, ordres, résultats et audit, avec idempotence et reprise après interruption.
- Relier des opérations d'administration authentifiées et autorisées, auditables et protégées contre le rejeu à la console Web ; vérifier l'appartenance des cibles et le contrôle d'accès par organisation.
- Fournir un point d'accès machine mTLS indépendant des sessions VPN et relier le service client à la distribution, aux résultats authentifiés et à la gestion des coupures.
- Traiter l'installation exclusive, la session VPN active, les contrôles de santé et le retour arrière ; qualifier l'ensemble sur les VM DEV explicitement identifiées.

## Vérifications

`dotnet run --project server/control-api/Kermaria.ControlApi.IntegrationTests -c Release` inclut les tests du contrat : clés incorrectes, altération, troncature, expiration, révocation, organisation, révision, ciblage et lots. La suite inclut aussi les tests HTTP préexistants de l'API. `dotnet build server/control-api/Kermaria.ControlApi/Kermaria.ControlApi.csproj -c Release -warnaserror` compile l'API. Aucun test de distribution réseau, installation MSI ou VM n'est revendiqué.
