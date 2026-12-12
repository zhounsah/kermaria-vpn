# Émission du grant L3 · séparation du tube et de la réponse

12 décembre 2026. Sur le couple signé 1.0.73/1.0.25, le reçu r10 atteste le refus avant configuration du signataire, le signataire disponible après sélection et l’export L3. Le client observe le refus d’une mauvaise approbation SPKI puis accepte le profil approuvé. La connexion atteint côté moteur `password_network_grant_issuance_refused`. Le reçu de cette version ne détermine pas la sous-étape du refus.

Le code initial appliquait deux secondes à l’ouverture vérifiée du tube et à l’échange. L’ouverture vérifie l’identité du service, l’exécutable épinglé, la signature Authenticode et les ACL du jeton avec deux démarrages PowerShell. Le correctif borne séparément l’ouverture vérifiée à huit secondes et l’échange à deux secondes. L’admission conserve sa propre échéance et relit le sujet, la révision, la génération et le droit avant envoi. La durée du grant et la fenêtre de droits ne changent pas.

Le moteur distingue ouverture refusée ou expirée, échange refusé ou expiré, réponse invalide et refus explicite du courtier. Le courtier indique une catégorie fixe côté serveur, sans loguer identifiants, jetons, données reçues, clé ou exception. Un refus est toujours sans grant ni session autorisée. Les contrôles de signature, d’identité, de taille, de type d’authentification et d’ACL gardent leurs parcours.

- `cargo test --locked --offline -p kvp-server --lib signed_kvp4_session_routes_ipv4_in_both_directions_on_tls_loopback` et le `cargo check` du moteur de production passent. Cette fixture injecte le signataire au courtier et ne mesure pas l’ouverture du tube protégé sur Windows.
- `DirectoryBrokerBudget.Tests --password-network-grant-fixture` passe et l’hôte de gestion commercial compile en Release. Aucun MSI n’a été construit avec ce diff.
- `cargo test --locked --offline -p kvp-server --lib password_grant_pipe_separates_verification_delay_and_wire_deadline` réussit. La fixture fait parvenir un échange réel sur un tube Windows local après un délai d’ouverture injecté. Le budget partagé expire avant l’envoi. Les deux budgets séparés laissent passer la réponse. Une réponse de longueur nulle et un échange silencieux rendent des catégories différentes. La fixture n’installe aucun service SCM et n’exerce pas l’Authenticode ni le contrôle d’identité du tube natif.
- Le test croisé `rust_grant_pipe_body_is_accepted_by_the_dotnet_broker` passe avec le vrai sérialiseur Rust et le vrai décodeur/validateur .NET du courtier. Les octets de fixture transitent par l’entrée standard. Le courtier signe avec une clé éphémère, puis le vérificateur compare liaison, routes et DNS. Cette preuve écarte une divergence de schéma pour la requête privée de fixture. Elle ne relit pas les octets du refus natif.

La limite des deux secondes est un écart source démontré. Son rôle exact dans le refus r10 demande la preuve du bench ou le diagnostic détaillé d’un candidat comprenant ce lot. Le TAP a un blocage distinct observé dans le même diagnostic : sa source transport n’était pas dans la liste autorisée de l’écoute. Aucun réglage système ni banc n’a été modifié dans ce worktree.

La mesure de Maxwell à 15 h 16 Paris donne 1 109,89 ms, 992,36 ms et 971,31 ms pour les deux sous-processus de vérification relus séparément. Ces trois sommes sont sous 2 s. Elles ne couvrent pas l’ouverture complète et l’échange de grant sur le tube.

Sur le couple signé 1.0.74/1.0.25, l’instance au même périmètre a franchi l’émission. Le relevé `grant-1074-r14-engine-admission-diagnostics.json` contient `password_network_grant_admitted`, puis `session_open` et la fermeture. Le reçu `grant-1074-native-wintun-r14.json` atteste un échec ultérieur du client sans état Wintun utilisable. Ce résultat sépare le défaut d’émission sur 1.0.73 du blocage client, dont la cause n’est pas identifiée.

## Instance fraîche et vrai TAP au second hub

12 décembre, 17 h 12 Paris. Les reçus privés du banc attestent le provisionnement neuf du moteur 1.0.74 avec les deux pairs attribués, une publication signée observée et l’export des profils de la révision 2 (`fresh-1074-initial-provision.json`, `fresh-1074-policy.json` et `fresh-1074-profiles.json`).

Le premier essai du client TAP 1.0.25 a atteint `Connected` avec une socket TLS établie, puis a échoué au contrôle d’adresse IPv4. Le profil Ethernet statique ne configure pas cette adresse. Après attribution contrôlée par Maxwell sur le vrai TAP, le reçu `fresh-1074-client-Tap.json` confirme `Connected`, une adresse Preferred et une socket établie. Cette étape valide l’admission TLS du pair L2 sur le second hub et son adressage local. Le trafic Wintun dans les deux sens et la restitution du circuit restent à observer.

Le reçu `fresh-1074-client-Wintun.json` relève un import réussi, une demande acceptée et le Wintun Up à 17 h 14 min 56 s Paris. L’adresse de fixture a été observée Preferred à 17 h 15 min 03 s alors que la session était `Connecting`. À 17 h 15 min 09 s, le client est `Faulted` (`engine_failure`), sans adaptateur ni adresse observés et sans socket établie. La demande OFF revient `Idle`. L’adresse transitoire situe le parcours au moins à l’étape de configuration IPv4. Elle ne confirme pas la sélection de la meilleure route directe, les routes signées, le DNS ni le trafic. Le reçu n’attribue pas la cause du défaut.

Le relevé après faute r2 compte zéro route ou règle DNS de fixture résiduelle. L’essai distinct r3 avec routes seules atteint `Faulted` (`configuration_or_evidence_invalid`) avant toute adresse Wintun observée. La tentative revient `Idle` avec zéro socket. Le relevé suivant confirme un journal DNS protégé écrit pendant r2 et toujours présent après r3. Si le grant r3 a été émis et vérifié, ce journal verrouille le parcours avant Wintun même pour un grant sans DNS. [Constat du journal et reproduction CIM](L3-NRPT-FIXTURES.md)


## Transit r3 avec le client signé 1.0.26

12 décembre, 18 h 00 à 18 h 04 Paris. Le moteur signé 1.0.74 provient de `aa2273c1`. Le MSI client signé 1.0.26 provient de `28410102`. Le reçu d’installation client `client-1026-diagnostic-install.json` donne code MSI 0, 1 118 fichiers vérifiés et journal de la 1.0.25 préservé à la mise à niveau. Le SHA-256 du paquet local concorde avec le reçu signé de vérification.

`fresh-1074-route-only-wintun-1026.json` confirme la réutilisation du profil approuvé, une connexion effective, une IPv4 Preferred, la route signée et une socket TLS. À 18 h 05 Paris, `fresh-1074-1026-r3-before-r4.json` observe la session toujours connectée et le journal protégé absent. Le produit a libéré ce journal au parcours normal. Le profil de la révision 3 porte seulement les routes de fixture. Aucune règle DNS attendue ou observée dans cette cellule.

`fresh-1074-route-only-data-1026.json` atteste deux échanges TCP indépendants entre le vrai TAP et Wintun. Dans chaque sens, 1 048 576 octets sont reçus et l’empreinte correspond à l’émission. Le contrôle ne trouve pas de route vers la destination hors préfixe de cette cellule. Le harnais restitue ses règles de test et sa route dédiée.

La révision suivante invalide la session Wintun active de r3 avec le témoin TAP conservé. Après fermeture, `fresh-1074-cli-off-1026-R3Closed.json` confirme OFF accepté à 18 h 10 Paris, client `Idle`, zéro socket extérieure, aucune adresse, route ou règle DNS de fixture et aucun journal protégé résiduel. Cette commande intervient après la fermeture provoquée par la révision. [Continuité du témoin et retrait](L3-PUBLICATION-SANS-COUPURE-L2.md)

## Rejeu r5 et OFF depuis la session active

Le 12 décembre, 18 h 18 à 18 h 26 Paris, le profil routes seules r5 est admis sur Wintun en TLS direct. La route privée est observée avec l’adresse Preferred. Le reçu `wintun-long-R5Direct.json` confirme les deux sens et la restitution des objets du harnais. Les deux récepteurs de test sont arrêtés et leurs règles supprimées.

Le reçu `fresh-1074-cli-off-1026-R5Long.json` confirme, avant OFF, `Connected`, une adresse IPv4 de fixture, les deux routes de fixture et une socket. Après OFF accepté, le client est `Idle` avec zéro adresse, route, règle NRPT, journal et socket du circuit. Le GO de recette est borné aux routes seules sur le couple signé 1.0.74/1.0.26 et au vrai TAP attribué. L’expiration au repos reste couverte sur fixtures. Le DNS natif observe le refus de sécurité. Aucun GO production.
