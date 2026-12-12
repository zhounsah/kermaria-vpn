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
