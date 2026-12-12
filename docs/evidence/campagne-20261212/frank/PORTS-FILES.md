# 12 décembre 2026 · Ports admis et files de sortie

Le statut commercial utilisait la liste des certificats historiques, qui excluait les ports des rattachements signés de comptes. Le témoin sur un hub n’ayant qu’un tel rattachement renvoyait une ligne absente. La lecture prend désormais les deux types de rattachement, en restant bornée à l’organisation authentifiée. La fixture de trafic commercial associe les ports KVP4 et KVP5, vérifie les deux admissions, déconnecte le seul titulaire du certificat et observe son retour avec une nouvelle génération. Le serveur lit les ports sans y publier le SID ou l’identité du compte.

Les rejets des files sont maintenant lisibles via `GET /api/v1/administration/ports`. Dans le périmètre de l’organisation, `data.hubs[].ports[].deliveryQueue` concerne le port de destination de la session et `data.bridges[].counters.deliveryQueue` la sortie vers le LAN. Chaque objet renvoie `policyRevision`, `full` et `closed` en chaînes décimales. Prendre les deltas sur le même moteur, la même révision et le même port. Une absence de données sur un moteur plus ancien reste une inconnue. La révision change le périmètre de comptage. Le retrait des objets change l’ensemble des ports visibles.

Les événements du moteur en mode commercial distinguent désormais `delivery_queue_full`, `delivery_queue_closed`, `bridge_delivery_queue_full` et `bridge_delivery_queue_closed`. Leur sortie est bornée aux puissances de deux du compteur par cause et port. Les champs `count` et `policy_revision` indiquent le cumul et sa révision. Utiliser les deltas d’API pour quantifier les refus. Conserver les événements pour localiser les premières occurrences et les seuils.

## Vérification

Sur RDC-07, Rust 1.99.1 GNU, .NET SDK 10.0.405, Node 24.19.0.

- `cargo test --locked --offline --lib -p kvp-server` passe 86 tests. La fixture à deux canaux bornés fait admettre les trames dans les deux sens, puis vérifie 31 saturations suivies de 7 fermetures distinctes par canal et le comportement à la limite du compteur. Contrôles de l’API moteur sur boucle locale et des sessions mTLS, Password et AD avec courtier de fixture.
- `dotnet run --project server/control-api/CommercialAuth.Tests/CommercialAuth.Tests.csproj -c Release` passe 110 vérifications sur HTTP local et objets de contrat, dont la précision u64, le refus de débordement et d’une révision incohérente. L’ancien parseur refusait le nouveau contrat.
- `node --test tests/bridge-authoring.browser.test.mjs` depuis server/web, Chrome sans fenêtre avec Playwright existant. Browser plugin not available. Sur la fixture locale /bridge-test, la préparation, le refus puis la validation et l’actualisation affichent les compteurs attendus. Titre Bridge test, aucune surcouche Vite ni erreur navigateur, libellés lisibles à 1 280 × 720 et 390 × 844. TypeScript et Vite passent en appelant leurs entrées Node du dépôt.
- Sur le moteur du lot précédent 73d81c0e, `KVP_TLS_SOAK_SECONDS=300` et `cargo test --offline --locked -p kvp-server --test ssl_tls_fabric tls_fabric_keeps_bidirectional_sessions_during_sustained_traffic -- --exact --ignored --nocapture` vérifient 60 000 trames et 41 720 000 octets par sens en 300 s avec les deux sessions TLS de boucle locale. Il s’agit d’une endurance cadencée avec PKI de fixture.

Recette sur le candidat installé à poursuivre avec les mesures sur le trajet physique. Aucune file n’a été agrandie.
