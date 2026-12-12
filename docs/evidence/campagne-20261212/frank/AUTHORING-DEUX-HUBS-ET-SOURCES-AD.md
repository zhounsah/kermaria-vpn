# Authoring de deux hubs routés et des sources AD

12 décembre 2026. Vérification HTTP locale. L’API de configuration a écrit le premier hub en révision 1 puis ajouté le second en révision 2, dans la même organisation et sans perdre le premier. Trois paramètres de source AD ont été enregistrés et relus chacun dans son organisation fictive. Aucune recherche LDAP n’a été lancée sur ces sources.

L’API `POST /api/v1/policy-authoring/hash` a transmis au vrai `kvp-commercial-authority` les deux interfaces du routeur, les deux directions `permits`, la route privée du sujet et la règle DNS. Le digest Rust observé a changé lorsque le seul suffixe DNS a changé. Le flux d’authoring historique de la console ne présente qu’une interface de routeur. Le DTO et la route JSON acceptent le document à deux interfaces. Le [test signé en boucle TLS](L3-GRANT-TLS-BOUCLE.md) couvre séparément l’admission et le transit dans ce type de topologie.

Commandes exécutées depuis le worktree :

- `cargo build --locked --offline -p kvp-server --bin kvp-commercial-authority`
- `dotnet run --project server/control-api/CommercialAuth.Tests/CommercialAuth.Tests.csproj -c Release -- --two-hub-authoring <chemin absolu du binaire local>`

Le compte local de la fixture n’est pas élevé. L’essai distinct de création d’un stockage d’autorité via `/api/v1/policy-authoring/authorities/prepare` s’est arrêté sur `Fresh machine storage requires an elevated administrator or LocalSystem` dans `StorageSecurity.EnsurePrivateDirectory`. Aucune signature API ni application sur service installé n’est attribuée à cet essai. La recette native réutilise l’autorité déjà provisionnée, dans le périmètre et avec le canal de Maxwell.

## Révision partagée des comptes locaux

Le reçu natif de préparation r9 s’est arrêté après création des hubs, avec configuration révision 2 et moteur r8. La garde du harnais exigeait une révision de comptes « 0 » dans chaque hub vide. La révision retournée par `LocalHubAccounts.View` est celle du snapshot global. Le test HTTP étendu crée le compte du premier hub et relit le second encore vide, déjà à la révision 1. Le second PUT avec `If-Match: 0` rend 409. Avec la révision relue il réussit. Les deux vues exposent ensuite la révision 2 et conservent leurs SID et droits respectifs. Le hash de la politique est calculé avec ces sujets réellement attribués par l’API.

## Revue du TAP statique avec DER publics

Le reçu natif r10 a observé le refus L3 sans signataire, le signataire disponible après sélection et l’export L3. La revue TAP avancée a rendu HTTP 400. La fixture rejoue `/api/v1/policy-authoring/profile/prepare` avec la même structure de profil et des DER publics éphémères. En omettant les trois propriétés de chemin, elle reçoit 400. Avec `rootCertificatePath`, `serverCertificatePath` et `clientCertificatePath` explicitement nuls, elle reçoit 200 et le jeton de revue. Les trois propriétés sont nullables et restent des paramètres requis lors de la désérialisation. La CRL LAB autorisée entre dans la revue d’import côté client.

## Séquence sur le banc autorisé

1. Relire `GET /api/v1/configuration`. Ajouter la seule entrée de hub nécessaire à la fixture par `PUT /api/v1/configuration`, motif et `If-Match` sur la révision relue. Garder la même organisation. Lire et conserver les autres objets.
2. À partir de la politique chargée, préparer les deux interfaces du routeur et les deux `permits`. Le sujet Password L3 et le vrai TAP L2 ont chacun un port, une MAC et un VLAN explicitement signés. La liste de voisins suit les adresses et MAC réellement attribuées. Le hub du TAP possède son segment Ethernet dédié et les ACL bidirectionnelles entre port TAP et port routeur. Rattacher les routes et DNS privés à `router.subject_networks` pour le seul sujet L3 de recette.
3. Calculer le hash via `/api/v1/policy-authoring/hash`. Pour une autorité de banc existante, préparer `operation=publish` et une approbation `ADVANCE` par `/api/v1/policy-authoring/prepare`, puis confirmer le même objet et le jeton de revue via `/confirm`. Utiliser l’autorité cataloguée, son historique et l’ancre et checkpoint enregistrés. L’ajout d’un hub ou d’une interface relève de la revue habituelle de topologie. Les transitions ultérieures limitées aux routes et DNS suivent le [parcours de continuité](L3-PUBLICATION-SANS-COUPURE-L2.md).
4. Appliquer par le parcours de politique autorisé correspondant à la garde installée, vérifier la révision et le hash chargés, puis exporter et approuver les profils issus de ces droits. Pour AD, confirmer séparément l’organisation et la source existante. Pour le transit Password, appliquer le signataire validé et comparer sa SPKI lors de l’import. Consulter les remises privées pour l’adressage prévolé et le renouvellement CRL.

Le propriétaire du banc attribue les adresses, la ressourcerie et la restitution. Aucun changement de réseau, d’annuaire ou d’installateur dans ce lot.
