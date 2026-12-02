# Préparation L3 SSL P0 — 2 décembre 2026

État : **préparation seulement ; aucun accès VM ni essai natif dans ce lot**. Le clone n'est pas autorisé pour ces essais avant généralisation confirmée et coordination. Les preuves datées du clone et les scripts `Clone*` appartiennent à leur responsable ; ne pas les modifier ici. Le nom Windows seul n'est pas une identité de VM.

## Blocage d'invocation

`Invoke-P0Guest.ps1` cible le client incident et refuse le clone ; il ne faut ni changer son reçu ni contourner son identité. `CloneGuards.ps1`, en cours de travail par l'autre agent, expose des contrôles d'identité et d'isolation mais ne constitue pas à lui seul un canal d'exécution L3. Coordonner un invocateur dédié qui vérifie en direct l'hôte Hyper-V, le GUID exact du clone, son nom, son SID distinct après généralisation, l'identité de l'invité et les switches privés et leurs membres avant chaque action. Le pair doit aussi être identifié par GUID et switch avec le canal P0 existant. Ne pas déduire ces contrôles d'un fichier JSON fourni par l'appelant.

Les scripts `L3-CheckProfile.ps1` et `L3-ObserveClient.ps1` sont des sondes **locales à l'invité** : leur contrôle de nom est complémentaire, pas une preuve GUID. Ne pas les lancer avant raccordement au canal vérifié. `L3-ObserveTraffic.ps1` contient un refus explicite et ne peut pas émettre de trafic tant que ce raccordement et ses tests ne sont pas intégrés. Cette barrière est volontaire ; ne pas la retirer par une exécution alternative.

## Contrats à relever avant activation

1. Relever le MSI réellement installé sur le clone, son SHA-256, sa signature et sa provenance ; relever Windows, Secure Boot, HVCI, état des services et isolation. Le MSI LAB strict est limité à `KVP-P0-CLONE1` pour installation et maintenance ; après renommage, rétablir ce nom avant maintenance, sans contournement. L'état d'installation reste à observer.
2. Sur le serveur P0 identifié, consulter via la console administrateur existante `GET /api/v1/local-hub-accounts/{org}/{hub}`, son suffixe `/application`, `GET /api/v1/hubs/{org}/{hub}/sessions` et `GET /api/v1/policy-authoring/authorities/{authorityId}/engine-policy`. Comparer sujet, compte actif, mode effectif `l3`, révision et SHA-256 entre application, autorité et moteur ; `applied` seul ne prouve pas le trafic. Les accès à la console restent authentifiés ; n'enregistrer ni mot de passe, ni jeton, ni contenu DPAPI.
3. Vérifier la politique signée effective : binding sujet/mode L3, MAC, port et VLAN ; interface routeur du même hub/VLAN et voisin correspondant à l'adresse et à la MAC du sujet ; ACL de ports dans les deux sens et règles IP/permits requis. Le chemin de publication existant est `POST /api/v1/policy-authoring/local-rights/prepare-current`, revue des changements et refus, puis `/confirm` dans la même session, avec révision et empreinte observées. Ces mutations ne sont ni réalisées ni autorisées par les sondes de ce lot. Ne pas supprimer d'objets indépendants ; arrêter si la revue dépasse le périmètre approuvé.
4. Exporter un profil L3 par `POST /api/v1/hubs/{organization}/{hub}/users/{identity}/profile`, avec `mode: l3`, adresse et nom TLS, nom d'adaptateur et, si nécessaire, racine publique et URL CRL du certificat. L'export vérifie le droit observé ; `profile_network_not_supported` peut signaler l'absence de routeur ou voisin `/30`. Importer et approuver par le parcours produit, puis relever séparément le hash du fichier et le hash du profil typé réellement chargé par le service : ils ne sont pas interchangeables.

`L3-CheckProfile.ps1` compare le SHA-256 du fichier public à une référence fournie et relève la portée, la révision, le mode Password et la paire IPv4 privée `/30`. Exemple **à exécuter uniquement dans le clone après mise en place du canal vérifié** :

```powershell
./L3-CheckProfile.ps1 -Path <profil-exporte> -ExpectedSha256 <sha256-fichier> -Organization <org> -Hub <hub> -ExpectedRevision <revision>
```

Ce prévol n'authentifie pas l'origine du profil et ne remplace ni l'import, ni la validation TLS, ni la politique serveur. Rapprocher `LocalIp`/`LocalMac` du voisin signé et `PeerIp`/`PeerMac` du routeur signé ; ne pas recopier des identités non vérifiées dans les preuves.

## Observations avant, pendant et après

Une fois l'identité de l'interface Wintun attribuée par le produit et par son GUID réellement observé, `L3-ObserveClient.ps1` relève signature/hash de la DLL, interface exacte, adresses, routes, DNS, MTU et service. Répéter avec le même GUID et `-Phase Before`, `Connected`, puis `After`, et comparer les captures ; l'absence d'interface à `Connected` est un refus. Le GUID doit provenir d'une preuve indépendante et non du nom d'adaptateur seul. Les sondes ne créent ni adresse, route, DNS, pare-feu, service ou adaptateur et ne réalisent aucun nettoyage.

```powershell
./L3-ObserveClient.ps1 -Phase Connected -InterfaceId <guid-wintun-observe> -WintunDll <chemin-wintun-installe>
```

Demander la connexion L3 avec le profil revu et l'identité autorisée, observer côté serveur la génération et le mode de session et côté client transport TLS/TCP, adresse `/30`, MTU et état Wintun. Capturer sur les seules interfaces du banc privé les paquets utiles et le flux TCP au port effectivement configuré. `Connected` ou TLS seul ne prouvent pas de trafic.

Après raccordement sécurisé de la sonde de trafic, tester depuis le clone vers le pair puis du pair vers le clone, avec source et destination explicitement validées et route de sortie observée. Le code de sonde prévoit `ping.exe -S` et compte les réponses ; une réponse ICMP n'est pas une preuve applicative. Prévoir aussi un échange applicatif avec marqueur non secret et accusé côté pair, ainsi que l'observation de la réponse côté client. Les règles de pare-feu ou routes nécessaires doivent suivre un plan d'action et retour arrière distinct, après revue ; aucune n'est créée ici.

**Limite de contrat à résoudre avant d'attendre un PASS :** pour un profil commercial Password sans grant réseau, `IpOverEthernetAdapter` n'autorise que `LocalIp` vers `PeerIp`, alors que l'export L3 utilise comme `PeerIp` l'interface routeur. Le serveur ne remet le trafic L3 qu'au port routeur ; ce dernier utilise ARP pour ses voisins. Un correctif client répond désormais sur le transport aux seules requêtes ARP correspondant au routeur et à l'adresse admis, après contrôle d'autorisation ; les tests client et routeur passent séparément sur fixtures. Le trafic intégré reste non démontré. La joignabilité d'un pair tiers et le retour ne sont pas établis : le codec rejette encore une destination ou source tierce. Le chemin Password refuse les droits réseau signés liés à un certificat, et l'import commercial refuse les DNS explicites. Le contrat de préfixes/routes/DNS associés au sujet Password exige une décision et une intégration coordonnées ; ne pas annoncer la recette routes/DNS Password comme prise en charge, ni fabriquer un écho ou une télémétrie de trafic. Aucune conclusion native.

## Refus et restitution

Exercer séparément, sur objets de banc explicitement attribués, compte invalide, absence de droit L3, révocation, nom ou chaîne TLS invalide et CRL indisponible. Relever le refus effectivement distinct ; un état `Faulted` ou une erreur TLS générique ne prouve pas une révocation. Après révocation ou OFF, vérifier fin de session et absence de nouveaux échanges dans les captures ; une absence de réponse seule n'est pas une preuve d'ACL. Pour une ACL, établir d'abord le trafic permis de référence puis comparer le flux interdit et la politique moteur observée.

Après OFF puis après perte transport, comparer interface GUID, adresses, routes et DNS aux relevés initiaux, avec le journal et l'état de nettoyage du produit. Ne retirer que les objets dont l'attribution et l'état attendu sont démontrés ; si l'état a divergé ou si le retrait est incertain, arrêter la recette et conserver les preuves sans nettoyage manuel. Décrire toute règle de pare-feu ou route de fixture créée par l'opérateur, son identifiant exact et son retour arrière vérifié. Ne pas effacer de données administrateur indépendantes.

## Sources et niveau de preuve

Références : `CommercialHubProfileExport.cs`, `CommercialLocalRightsPublication.cs`, `CommercialManagedPolicy.cs`, `L3ActiveSession.cs`, `IpOverEthernetAdapter.cs`, `WintunIpConfigActive.cs`, `crates/kvp-server/src/lib.rs` et `router.rs`, `MATRICE.md` SSL-02. Les sondes sont à vérifier sous Windows avant utilisation ; absence de test natif, de connexion VM et de changement produit dans ce lot.
