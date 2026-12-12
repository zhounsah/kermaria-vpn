# Émission du grant L3 · séparation du tube et de la réponse

12 décembre 2026. Sur le couple signé 1.0.73/1.0.25, le reçu r10 atteste le refus avant configuration du signataire, le signataire disponible après sélection et l’export L3. Le client observe le refus d’une mauvaise approbation SPKI puis accepte le profil approuvé. La connexion atteint côté moteur `password_network_grant_issuance_refused`. Le reçu de cette version ne détermine pas la sous-étape du refus.

Le code initial appliquait deux secondes à l’ouverture vérifiée du tube et à l’échange. L’ouverture vérifie l’identité du service, l’exécutable épinglé, la signature Authenticode et les ACL du jeton avec deux démarrages PowerShell. Le correctif borne séparément l’ouverture vérifiée à huit secondes et l’échange à deux secondes. L’admission conserve sa propre échéance et relit le sujet, la révision, la génération et le droit avant envoi. La durée du grant et la fenêtre de droits ne changent pas.

Le moteur distingue ouverture refusée ou expirée, échange refusé ou expiré, réponse invalide et refus explicite du courtier. Le courtier indique une catégorie fixe côté serveur, sans loguer identifiants, jetons, données reçues, clé ou exception. Un refus est toujours sans grant ni session autorisée. Les contrôles de signature, d’identité, de taille, de type d’authentification et d’ACL gardent leurs parcours.

- `cargo test --locked --offline -p kvp-server --lib signed_kvp4_session_routes_ipv4_in_both_directions_on_tls_loopback` et le `cargo check` du moteur de production passent. Cette fixture injecte le signataire au courtier et ne mesure pas l’ouverture du tube protégé sur Windows.
- `DirectoryBrokerBudget.Tests --password-network-grant-fixture` passe et l’hôte de gestion commercial compile en Release. Aucun MSI n’a été construit avec ce diff.

La limite des deux secondes est un écart source démontré. Son rôle exact dans le refus r10 demande la preuve du bench ou le diagnostic détaillé d’un candidat comprenant ce lot. Le TAP a un blocage distinct observé dans le même diagnostic : sa source transport n’était pas dans la liste autorisée de l’écoute. Aucun réglage système ni banc n’a été modifié dans ce worktree.
