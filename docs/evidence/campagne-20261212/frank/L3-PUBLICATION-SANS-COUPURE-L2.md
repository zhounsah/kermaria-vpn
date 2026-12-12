# Publication des seuls droits réseau L3 · continuité L2

12 décembre 2026. Lot source sur `codex/vpn1212-frank`, au-dessus de `cd1ececc`. La correction du parseur client de revue est intégrée séparément sur `main` à `a32ed187`.

Le parcours d’application compare les deux documents signés. Un successeur adjacent, encore admissible et limité à `router.subject_networks` peut être appliqué à chaud par la transaction locale existante. L’activation, le changement de routes ou de DNS et le retrait sont pris en charge sans appeler le démarrage ou l’arrêt du service. Le moteur valide de nouveau les signatures, le prédécesseur et le journal protégé. Il préserve le fabric, l’époque et les générations L2. Les admissions L3 liées aux droits réseau, y compris une admission sans grant qui devient concernée par leur activation, sont fermées. Le grant suivant est lié à une nouvelle génération et à la nouvelle révision.

L’administration refuse un prédécesseur expiré, une révision non adjacente ou une préparation qui exige un changement de courtier pour un delta limité aux droits L3. Les transitions mixtes conservent leur revue d’interruption. Sur le parcours indexé avec dépositaire indépendant, la procédure actuelle vide toutes les sessions. L’API refuse donc un nouveau changement limité aux seuls droits réseau L3 avant de lancer ce drain, avec `subject_network_live_transition_requires_scoped_custody`. La reprise d’une transaction déjà engagée suit son reçu existant. Ce lot ne modifie pas le modèle de confiance du dépositaire.

| Vérification | Observation locale |
| --- | --- |
| `cargo test --locked --offline -p kvp-server --lib private_route_and_dns_changes_preserve_l2_generations_and_pending_delivery` | 1 succès. Activation, changement des routes/DNS et retrait ferment les admissions L3 prévues. Deux générations L2 et l’époque restent identiques. Une livraison L2 mise en file avant la transition reste éligible. La trame attendue est livrée avant et après chaque transition. Le test utilise le fabric produit et des sessions de fixture. |
| `cargo check --locked --offline -p kvp-server --bin kvp-server-production` | Succès avec le lecteur de transaction protégée. |
| `CommercialPolicyAuthoring.Tests --subject-network-transition` et `--subject-network-dto` | Le classement API couvre activation, DNS, retrait, succession expirée ou non adjacente et delta mixte. Les DTO Web et signés portent routes et DNS. |
| `DirectoryBrokerBudget.Tests --password-network-grant-fixture` | Deux sélections explicites successives ouvrent chacune leur clé éphémère. Le grant émis après remplacement est accepté avec la nouvelle SPKI et rejeté avec l’ancienne. La fixture exerce aussi la priorité et l’absence de repli. |
| `CommercialAuth.Tests` | 120 contrôles HTTP et protocolaires sur une instance isolée. Lecture et écriture anonymes du réglage refusées, contrôles du motif, de l’organisation, de l’If-Match et du signataire commercial absent. Modification administrateur avec révision exacte observée. |
| `node --experimental-transform-types --test src/policyTransition.test.mjs` | 11 succès. La console distingue l’application à chaud et le consentement d’interruption des transitions historiques. |
| `L3QualificationRouting` | ARP lié et encodage par préfixe autorisé sur fixtures. Le parcours Password legacy refuse les IPv4 hors /30, un DNS non signé dans le profil et l’endpoint V1 certificat. Aucun trajet natif Wintun/DNS testé ici. |

À ce stade, le remplacement de clé est couvert sur une nouvelle émission. Les grants déjà acceptés restent bornés par leur session, leur révision et leur échéance. Aucune intervention sur un annuaire réel ni sur un banc dans ce worktree.

## Relecture du témoin TAP sur le moteur signé 1.0.74

12 décembre, 17 h 20 à 17 h 22 Paris. La cellule fraîche retire seulement le DNS des droits réseau signés, de la révision 2 à la révision 3. La revue officielle indique qu’aucune interruption de service n’est requise. La confirmation écrit la configuration et rend `pending`. Le premier contrôle (reçu `fresh-1074-route-only-transition.json`) voit encore la révision 2 et le même témoin TAP.

La relecture séparée (reçu `fresh-1074-route-only-effective.json`) atteste la révision 3 `applied` et le hash exact publié. Le PID et la socket du témoin TLS ainsi que la génération de sa session TAP correspondent à ceux d’avant la transition. Le témoin reste admis. Cette fenêtre atteste l’application à chaud et la continuité d’identité de la session sur le moteur installé avec le client 1.0.25. Les octets de transit sont observés ensuite avec le client Wintun 1.0.26. [Reçus du transit r3](L3-EMISSION-GRANT-DIAGNOSTIC.md)

Le 12 décembre à 18 h 08 Paris, la révision 4 rétablit le DNS signé. La revue et le reçu `fresh-1074-restore-dns-transition.json` attestent de nouveau l’application du delta sans interruption de service, avec même PID, même socket et même génération TAP. La connexion Wintun encore active en r3 avant la publication est relevée en échec après le passage à r4. Le reçu `fresh-1074-1026-r3-after-r4.json` donne zéro adresse, route et socket du tunnel et aucun journal DNS résiduel. Cette observation couvre l’invalidation d’une admission précédente et la restitution Wintun après changement des droits. Elle laisse la résolution DNS hors du scénario positif.
