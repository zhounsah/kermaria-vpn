# SSTP P1 — raccordement et arbitrage à transmettre

Constat statique du 12 décembre 2026 à la base `65610a53` et sur la tranche
cliente `82a4b085`. Aucun système ni banc n'a été interrogé pour ce constat.

## Chemin existant et coupures

| Maillon | État observé dans le code | Conséquence |
|---|---|---|
| Client SSTP | `WindowsSstpLifecycle.ConnectAsync` retourne `ActivationDisabled` ; `NativeCapability` vaut toujours null ; l'adaptateur classe un handle RAS comme ambigu. | Aucun dial utilisable, aucune propriété exclusive native prouvée. |
| Demande SSTP | `SstpInspectionRequest` et son entrée sont limités à `LAB_ONLY` ; le hash PBK et le lecteur d'entrée inspectent un profil, pas la provenance complète de la configuration EAP consommée. | Ce contrat ne constitue pas un profil commercial ni une autorisation EAP. |
| Gestion native | `ManagedNativeContract.Protocol` accepte IKEv2, L2TP/IPsec et WireGuard ; le stage signé porte notamment sujet, bail, politique, endpoint, routes et DNS, mais pas de liaison complète à une identité/configuration EAP consommée par RAS. | Réutilisation du stage à instruire, pas de stage SSTP simplement activable. |
| Agent | `ManagedNativeSession` valide préautorisation, stage et bail, puis supervise interface, routes, DNS et renouvellement. `ManagedNativeRas` choisit seulement IKEv2 ou L2TP dans son chemin RAS. | Le passage SSTP exige une intégration concertée à l'Agent et au contrat, hors mandat de modification. |
| Serveur | L'API commerciale annonce SSTP indisponible et le test du Host refuse `sstp`. Les inventaires RRAS documentés laissent PPP non classé : PPP peut correspondre à plusieurs protocoles. | Pas de fournisseur serveur SSTP raccordable dans les seuls fichiers SSTP existants ; aucune classification depuis PPP ou un nom de port. |

Sources : [cycle client](../../../../windows/client/Kermaria.Sstp/SstpDialLifecycle.cs),
[adaptateur](../../../../windows/client/Kermaria.Sstp/NativeRasDialAdapter.cs),
[inspection](../../../../windows/client/Kermaria.Sstp/SstpInspection.cs),
[contrats gérés](../../../../shared/Kermaria.NetworkAccess/ManagedNativeContracts.cs),
[session gérée](../../../../windows/client/Kermaria.Agent/ManagedNativeSession.cs),
[RAS géré](../../../../windows/client/Kermaria.Agent/ManagedNativeRas.cs),
[corrélation RRAS](../../../../windows/server/Kermaria.Rras/README.md),
[test Host](../../../../windows/server/Kermaria.NativeGateway.Host/Tests/Program.cs),
[disponibilité commerciale](../../../../server/control-api/Kermaria.ControlApi/CommercialAdministrationApi.cs).

## Décisions à instruire avec le responsable

1. **Autorité et identité.** Définir comment le stage signé existant, ou une
   extension approuvée de celui-ci, lie une identité utilisateur authentifiée,
   le mode L3 et ses droits, le bail et sa révision, le serveur, la méthode EAP
   et la configuration réellement consommée. Définir qui vérifie cette liaison
   et qui détient les clés, sans transformer un nom de connexion ou une simple
   concordance de chaînes en preuve d'authentification. Un certificat client ne
   devient obligatoire que pour le type d'authentification ou la stratégie qui
   l'exige ; validation TLS du serveur et révocation restent requises.
2. **Exécution RAS.** Établir la provenance stable PBK/EAP jusqu'à consommation,
   l'acquisition non interactive autorisée dans le bon contexte utilisateur,
   l'absence de repli implicite et la preuve de propriété du handle entre
   processus. Préciser le traitement des opérations incertaines, du teardown et
   des crashes. L'instantané de la tranche cliente détecte des dérives observées
   mais ne répond pas à ces questions ni aux courses ABA.
3. **Fournisseur serveur.** Choisir et qualifier une source native authentifiée
   qui identifie réellement le protocole SSTP et le principal de la même
   session, et prouve sa liaison au bail avant admission. Si RRAS ne fournit pas
   cette preuve avec ses contrats documentés, décider d'un fournisseur adapté
   après analyse de coût, migration, coexistence et garanties. Le présent lot
   ne choisit pas de nouvelle topologie ni ne modifie RRAS.
4. **Intégration.** Mandater séparément les changements nécessaires des contrats
   partagés, de l'Agent, du Host et de l'API ; conserver les vérifications de
   signature, anti-rejeu, révocation, isolation, refus par défaut et les chemins
   existants. La présence d'un certificat machine dans le contrat géré actuel ne
   démontre pas à elle seule une exigence de certificat client EAP SSTP.

## Recette à préparer pour Maxwell

Sur un banc isolé expressément autorisé, consigner versions, configuration
et état initial, sans exporter les secrets. Vérifier la chaîne et le nom du
serveur, établir le lien entre sujet autorisé et identité EAP effectivement
authentifiée, puis corréler bail et révision, handle RAS détenu, transport
SSTP, interface, adresse, routes et DNS. Prouver l'admission et le trafic dans
les deux sens avant d'annoncer une connexion. Tester séparément identité,
méthode et configuration EAP substituées, certificat serveur invalide ou
révoqué, droits et révision périmés, rejeu, absence de preuve SSTP, handle
ambigu, routes/DNS divergents, annulation et révocation en session. Constater
la fermeture et la restitution, puis la reconnexion et la coexistence sans
affecter le SSTP existant. Toute preuve manquante ou teardown incertain doit
conserver le refus ou la quarantaine ; aucun résultat natif n'est revendiqué ici.
