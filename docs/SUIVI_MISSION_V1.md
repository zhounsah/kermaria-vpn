# Kermaria VPN — suivi de la mission V1

## Référence et reprise

- Cahier des charges du 24 novembre 2026, [version 1.0](../Kermaria_VPN_Cahier_des_charges_Codex_V1.0.md). SHA-256 `f7a742cca80e8569d8e4661af1fd62e365194662af1ed4756b687bd041ce006b`.
- Baseline `bf55f864` sur `main`. Les modifications locales préexistantes dans la note de recette WAN et dans `.tmp/` sont à préserver. Le cahier des charges a été fourni dans le worktree.
- Statut de la mission `PARTIAL`. Chaque verdict d'implémentation décrit les sources inspectées. Les verdicts de recette décrivent les essais exécutés pendant la mission. `NOT_RUN` signifie qu'un scénario de recette reste à exécuter.
- Le banc se limite aux sources, au poste de développement et à des environnements isolés identifiés. Les noms de serveurs de la spécification désignent leurs rôles dans la cible et dans la matrice de recette.

## Inventaire initial

| Domaine | Entrée de livraison ou contrat | Base de qualification |
| --- | --- | --- |
| Moteur et politique | [Entrée Rust commerciale](../crates/kvp-server/src/bin/kvp-server-production/commercial.rs), [serveur](../crates/kvp-server/src/lib.rs), [contrats](../contracts/README.md) | Tests locaux de magasin, portée, opérations et listener. |
| Réseau | [Commutateur](../crates/kvp-switch/README.md), [bridge](../crates/kvp-server/src/ethernet_bridge.rs), [routeur IPv4](../crates/kvp-router/README.md) | Reprendre les preuves natives par mode, pilote, date et version. |
| Client et pilotes | [Agent](../windows/client/Kermaria.Agent/Kermaria.Agent.csproj), [client Windows](../windows/client/Kermaria.L3Active.Client/Kermaria.L3Active.Client.csproj), [pilote NDIS de laboratoire](../windows/driver/README.md) | Distinguer TAP, Wintun et miniport NDIS ainsi que leurs filières de packaging. |
| Administration | [Host commercial](../server/control-api/Kermaria.CommercialHost/CommercialHost.csproj), [Web commercial](../server/web/src/main.tsx), [assistant Windows](../server/production-edition/Setup/Program.cs), [configuration](../shared/Kermaria.Configuration/ConfigurationStore.cs) | API locale avec authentification fixture. Administration de cluster et console Windows complète à construire. |
| HA | [Contrôleur Windows](../server/control-api/Kermaria.ControlApi/EngineWindowsHa.cs), [host](../server/production-edition/Host/CommercialEngineService.cs), [relais TCP](../server/tcp-ingress/README.md), [banc Rust](../crates/kvp-ha-lab/README.md) | Gardes locales, preuve de cession, relais TCP/mTLS sur boucle locale et simulation. La HA IPsec et la HA du VPN TLS ont des campagnes distinctes. |
| Livraison | [MSI serveur](../server/production-edition/msi/Build-Msi.ps1), [outils de publication](../tools/release/README.md), [CI](../.github/workflows/ci.yml) | Recenser versions et signatures par artefact puis tester installation vierge, mise à jour et restauration. |

## Matrice de conception

Les identifiants de la colonne Recette correspondent au §11.1. Les lignes marquées `PARTIAL` ont au moins un élément de code ou de contrat identifié. `NOT_TESTED` signale une recherche à compléter.

| Décision | Exigence | État initial et travail restant | Recette |
| ---: | --- | --- | --- |
| 1 | Deux nœuds autonomes | `PARTIAL` · La promotion automatique Windows est déclenchée par Zabbix. Ajouter la décision autonome. | HA-03/04 |
| 2 | Abstention en partition ambiguë | `PARTIAL` · La promotion Windows échoue sans cession prouvée. Qualifier une partition et séparer l'autorité d'écriture de la VIP. | HA-06/07 |
| 3 | Préférence au retour et maintien des sessions | `PARTIAL` · Le relais choisit les nouveaux flux selon des observations locales ou inter-nœuds authentifiées. En boucle locale, la perte du canal mTLS écarte le pair pour les nouvelles connexions et conserve le flux établi. Intégrer la maintenance HA et qualifier la topologie cible. | HA-08 |
| 4 | Point d'entrée TCP | `PARTIAL` · Relais TCP avec transparence TLS vérifiée en local et enregistrement SCM par revue explicite de la publication et de la configuration. Qualifier l'installation signée et le rattachement à la VIP. | HA-01/02, NET-01 |
| 5 | Répartiteur indépendant du moteur | `PARTIAL` · API administrative pour le frontal et l'observateur en processus SCM distincts, avec configuration liée par digest. Qualifier leur démarrage natif et la continuité sous panne du moteur. | HA-01/03 |
| 6 | Principal via frontal, secours direct | `PARTIAL` · Sélection TLS existante. Qualifier les deux chemins dans la topologie de laboratoire. | HA-05, NET-01 |
| 7 | TCP 443 puis 9443 | `PARTIAL` · Profils importés, assistant Web et API acceptent un secours explicite. Le parcours Ethernet direct expose encore une seule cible. La bascule d'un tunnel mTLS natif sur deux nœuds reste à qualifier. | HA-05, NET-01 |
| 8 | Maître dynamique | `PARTIAL` · Magasin de configuration local. Journal transactionnel et transfert du maître à réaliser. | HA-09, ADM-01 |
| 9 | Durabilité et réplication différée | `PARTIAL` · Révisions locales persistées. Ajouter les garanties de réplication et les états d'acquittement. | HA-09 |
| 10 | Hubs bridgés et distribués | `PARTIAL` · Commutateur et pont local présents. Overlay, mobilité MAC et protection contre les boucles inter-nœuds à qualifier. | L2-01/02 |
| 11 | DHCP, relais, NAT et routage configurables | `PARTIAL` · Routage IPv4 et DHCP externe identifiés. Vérifier les services intégrés par hub et la cohérence des baux. | L3-01 |
| 12 | Web, Windows et API par nœud | `PARTIAL` · Web/API et assistant Windows local. Ajouter la gestion de cluster et ses droits. | ADM-01 |
| 13 | Rolling update et rollback | `PARTIAL` · Les gardes MSI couvrent le frontal et l'observateur. Le réenregistrement d'un service arrêté peut lier un nouveau manifeste à sa configuration existante. L'orchestration HA et la preuve native N/N+1 restent à faire. | HA-11, OPS-02 |
| 14 | Extensibilité au-delà de deux nœuds | `NOT_TESTED` · Établir les contrats d'extension au cours de la conception HA V1. | HA-01 à HA-09 |
| 15 | Connecteurs officiels et SDK futur | `PARTIAL` · Modules, AD et intégration Zabbix identifiés. Cartographier la couverture et borner les droits. | ADM-01, SEC-03 |
| 16 | Licence en ligne ou signée hors ligne | `NOT_TESTED` · Inventorier les contrats de licence et établir le maintien des tunnels lorsque le service est indisponible. | OPS-03 |
| 17 | PKI externe et interne | `PARTIAL` · Identités TLS, vérification CRL et outils PKI existants. Qualifier la filière interne, rotation et indisponibilité. | SEC-01 |
| 18 | Zero Trust et conformité | `PARTIAL` · Authentification, politique signée et droits par hub. Qualifier les sources de conformité, quarantaine et réévaluation. | SEC-03 |
| 19 | Supervision consultative | `PARTIAL` · Le frontal dispose d'un canal d'observation mTLS direct. Le chemin actuel de promotion Windows reste déclenché par Zabbix et doit être raccordé à la décision autonome. | HA-04/06 |
| 20 | Profils HA explicites | `NOT_TESTED` · Modèle et transitions à implémenter dans le runtime. | HA-06/07 |
| 21 | Contournement VIP | `NOT_TESTED` · Prévoir des points d'entrée distincts, éligibles et sans boucle. | HA-13 |
| 22 | PROXY v2 de confiance | `PARTIAL` · Le relais accepte et réémet les en-têtes TCP IPv4/IPv6. Le listener commercial KVP4/KVP5 les accepte sur activation explicite et après vérification du pair TCP. La chaîne de déploiement et les sondes frontales restent à qualifier. | NET-02 |
| 23 | Trois rôles HA | `PARTIAL` · Le modèle Windows actuel couple VIP et moteur. Concevoir trois autorités et états distincts. | HA-06/08, ADM-01 |
| 24 | Rattrapage avant reprise | `PARTIAL` · Comparaison d'empreinte dans la HA existante. Interdire l'éligibilité sans fraîcheur des données critiques répliquées. | HA-09, SEC-02/04 |
| 25 | Révocation active | `PARTIAL` · Révocation de politique et déconnexion administrative existent. La désactivation locale bloque la nouvelle authentification. Relier les changements de droits à la session active et qualifier l'isolement. | HA-10, SEC-03 |
| 26 | Mobilité avec identité réseau stable | `PARTIAL` · Agent de reconnexion et chemins TAP/Wintun. Qualifier les changements d'interface, l'adresse et l'absence de fuite. | HA-12 |
| 27 | Retour au primaire à la reconnexion | `PARTIAL` · Le sélecteur repart de la première cible à chaque connexion. Qualifier le maintien d'un tunnel sur le secours et la reconnexion après coupure. | HA-05/08 |
| 28 | Readiness par serveur, hub et VLAN | `PARTIAL` · Le frontal consomme les observations locales et distantes mTLS et vérifie la politique, le point d'écoute et la fraîcheur. Le pair distant est lié au cluster, au nœud et à la génération configurés. L'autorité de génération et les sondes applicatives par hub/VLAN restent à intégrer. | HA-14 |
| 29 | Audit sécurisé et SIEM | `PARTIAL` · Historique de configuration, événements moteur et journaux locaux. Ajouter la vue, la vérification et l'export. | ADM-01, SEC-03 |
| 30 | Sauvegarde et restauration | `PARTIAL` · Retour local comme nouvelle révision et sauvegarde protégée de migration. Réaliser la sauvegarde et la restauration du cluster. | OPS-01 |
| 31 | Débit, QoS et instrumentation | `PARTIAL` · Compteurs, files et limites dans le code. Établir une référence TLS L2/L3 bidirectionnelle reproductible. | PERF-01 |
| 32 | Cycle de qualification ≤ 10 min | `PARTIAL` · Le lanceur Windows supervise et rapporte trois suites locales précompilées. Ajouter le watchdog global indépendant, l'attestation du build et les suites restantes. | §11 |
| 33 | Livraison complète sans déploiement intermédiaire | `PARTIAL` · Implémentation et recette en cours. | Tous |

## Registre des décisions et ordre d'intégration

1. Les ports TCP de la cible sont des valeurs d'un profil administrateur. Le client neutre conserve une liste explicite, ordonnée et sans doublon adresse/port. Le premier endpoint reste lié à l'adresse et au port déclarés dans le profil. La confiance TLS et le refus de repli après une erreur de sécurité s'appliquent à chaque tentative.
2. Le produit conserve le comportement de sécurité de la HA existante pendant la construction du nouveau frontal. Implémenter séparément admission du frontal, propriétaire VIP et autorité d'écriture. L'ambiguïté de partition doit être visible dans l'état runtime et dans l'audit.
3. Établir les frontières de réplication entre paramètres globaux et locaux avant de créer le journal. Les identités privées propres au nœud restent locales. Un nœud au retour doit prouver l'état de sécurité avant de servir.
4. Une empreinte principale reste obligatoire dans les profils importés. Une cible de secours peut déclarer sa propre empreinte. Les revues Web et Windows la rendent visible avant confirmation et l'empreinte du profil couvre l'ordre et les valeurs. Chaque connexion doit vérifier le même nom DNS, sa chaîne et la révocation. Pour un frontal qui peut joindre deux moteurs aux clés distinctes via une même cible, il reste à autoriser explicitement plusieurs identités de serveur sur cette cible. Une fermeture après établissement TCP pendant la négociation TLS reste traitée comme un échec de sécurité indéterminé.
5. Le service frontal vérifie les observations indépendamment pour chaque backend. La preuve HMAC locale couvre le nonce et le corps exact. Le service d'observation inter-nœuds publie la preuve du moteur local via TLS 1.3 mutuel sur une écoute dédiée. Il utilise des identités sélectionnées dans le magasin machine. Le frontal exige une observation éligible et fraîche pour les nouvelles connexions. La génération comparée est celle de la configuration protégée. La coordination durable des rôles reste une responsabilité séparée.
6. Les sorties L0 à L8 suivent le §12 de la spécification. L0, L1 et L2 sont en cours. L3–L8 restent ouverts.

## Recette de référence et blocages

| Exécution | Périmètre | Résultat |
| --- | --- | --- |
| `cargo test --locked -p kvp-server --lib -- --test-threads=2` sur `bf55f864` | `UNIT` et `INTEGRATION` sur le poste Windows, dont socket locale | `PASS` 35 tests, 0 échec. |
| `dotnet run --project server/control-api/Kermaria.Commercial.Tests/Tests.csproj --configuration Release --no-launch-profile -- <répertoire fixture>` sur `bf55f864` | `INTEGRATION` HTTP loopback et gardes unitaires HA Windows | `PASS` 35 vérifications. Le répertoire fixture est un argument requis. |
| `cargo test --locked -p kvp-server --test ssl_tls_fabric -- --test-threads=2` | `INTEGRATION` TLS TCP et WSS sur boucle locale, PKI éphémère et trames de test | `PASS` 7 tests. L2 isolé, IPv4 bidirectionnel, révision/rejeu et fermeture par politique. |
| `cargo test --locked -p kvp-transport-quic --test tls_tcp --test wss_data -- --test-threads=2` | `INTEGRATION` TCP 1.3/mTLS et WSS sur boucle locale avec PKI de test | `PASS` 20 tests. Vérification du nom, de la chaîne, des CRL, de l'admission et des échanges. |
| `dotnet build windows/client/Kermaria.Agent.Tests/Kermaria.Agent.Tests.csproj --configuration Release` puis `--protocol-selection`, `--commercial-profile-import`, `--direct-ethernet` | `UNIT`, `SIMULATED`, et intégration socket TCP ou import fixture | `PASS` build sans avertissement ni erreur, sélection et 60 vérifications d'import. `NOT_RUN` pour la publication protégée sous élévation. |
| `dotnet run --project windows/client/ProductionProfile.Tests/ProductionProfile.Tests.csproj --configuration Release --no-launch-profile` | `UNIT` conversion, ordre, empreinte du profil et validation des entrées | `PASS` 55 assertions. Les deux suites ciblées ont d'abord échoué sur la contrainte de port unique. |
| `dotnet run --project server/tcp-ingress/TcpIngress.Tests/TcpIngress.Tests.csproj --configuration Release --no-launch-profile` | `INTEGRATION` sockets loopback, avec observations fournies par les tests | `PASS` transfert, secours, retour du préféré avec préservation des flux, expiration de readiness, half-close, annulation et négociation TLS 1.3 mutuelle. |
| `pwsh -NoProfile -File scripts/Invoke-V1QuickQualification.ps1` | `INTEGRATION` local sur DLL Release précompilées | `PASS` trois suites en 4,29 s. Rapport [JSON](evidence/v1-local-20261124/qualification-rapide.json). Les fixtures propres au lanceur ont vérifié les sorties `PASS`, `FAIL` et `TIMEOUT`. |
| Windows, ajout de l'empreinte par cible le 25 novembre | `UNIT` et `INTEGRATION` fixtures du protocole et de l'import | `PASS` build de l'agent et de la fenêtre WPF, sélection TLS, 70 vérifications d'import, 56 assertions de conversion et suite de contrats WPF. L'installation d'un profil sous élévation reste `NOT_RUN`. |
| API et Web, préparation et contrôle du secours le 25 novembre | `UNIT` et `SIMULATED` | `PASS` authoring .NET, compilation TypeScript, build Vite et 70 tests Node. La commande directe `node --experimental-transform-types --test` a exécuté la liste de suites du script npm après échec de résolution de `node` dans le sous-processus npm. Le parcours navigateur et la publication du profil sur Windows restent `NOT_RUN`. |
| `cargo test --locked -p kvp-server --lib -- --test-threads=2` après ajout de l'observation d'admission le 25 novembre | `UNIT` et `INTEGRATION` avec moteur et API sur deux sockets loopback | `PASS` 35 tests. Refus d'accès hors du périmètre, distinction entre socket liée et boucle d'admission démarrée, révision et empreinte réelles, arrêt observé. |
| `cargo build --locked --offline -p kvp-server --bin kvp-server-production` et `cargo test --locked --offline -p kvp-ha-lab -- --test-threads=2` | Build Windows et scénarios `SIMULATED` | `PASS` compilation du binaire et 7 scénarios HA simulés. |
| Suite `TcpIngress.Tests` le 25 novembre | `INTEGRATION` sur sockets loopback et vecteurs du protocole | `PASS` métadonnées PROXY v2 d'un pair autorisé, données applicatives intactes, rejet d'un pair non listé et délai sans en-tête. `PASS` [cycle rapide](evidence/v1-local-20261124/qualification-rapide-20261125.json) de 5,19 s. |
| Transport Rust PROXY v2 et extrait de configuration commerciale le 25 novembre | `UNIT` et `INTEGRATION` sur boucle locale, PKI de test | `PASS` 14 tests de bibliothèque, 13 tests TLS/TCP et test d'autorisation du listener PROXY. Une fixture PKI préexistante reste ignorée. Build du moteur commercial et de son host .NET `PASS`. |
| Observation d'admission Rust/.NET, `KVP_INGRESS_DOTNET_TEST_DLL` renseigné lors de `cargo test --locked --offline -p kvp-server --lib -- --test-threads=2 --nocapture` | `UNIT` et `INTEGRATION` en boucle locale, moteur Rust et client .NET réels | `PASS` 36 tests, dont observation positive avec la clé dédiée et refus du jeton d'administration. |
| `TcpIngress.Tests`, `Host/tests` et publication x64 du host Windows | `UNIT`, `INTEGRATION` en boucle locale avec observations synthétiques et vérification du layout de build | `PASS` routage sur le secours, retour du préféré et maintien de la session ouverte. Réponses périmées, altérées ou hors politique rejetées. Bibliothèque `Kermaria.TcpIngress.dll` présente dans la publication. Enregistrement et démarrage SCM `NOT_TESTED`. |
| Nouveau cycle rapide et `cargo test --locked --offline -p kvp-server --bin kvp-server-production` | Qualification locale, sans déploiement | `PASS` trois suites en 5,97 s. Binaire Rust, 10 tests réussis et 2 tests natifs ignorés faute de fixtures. |
| `TcpIngress.Tests` et `Host/tests` Release après intégration du canal d'observation distant | `INTEGRATION` en boucle locale avec sockets réelles, sources d'admission de test et PKI éphémère | `PASS` TLS 1.3 mutuel, nom et pins, client révoqué malgré pin autorisé avec CRL signée en ligne, contrôle du cluster/nœud/génération/politique et perte du canal sans interrompre le flux établi. Schémas du host et refus de configuration vérifiés. Le test d'observation locale avec moteur Rust réel passe aussi. |
| Nouveau cycle rapide du 25 novembre, après ajout du canal mTLS | Trois suites locales précompilées | `PASS` en 8,27 s. [Rapport JSON](evidence/v1-local-20261124/qualification-rapide-mtls-20261125.json). Le démarrage SCM et la topologie distante native restent `NOT_TESTED`. |
| Routes d'enregistrement facultatif du frontal et de l'observateur, tests HTTP commerciaux et tests du host Windows | `UNIT` et `INTEGRATION` locale | `PASS` API réservée à l'administrateur, origine étrangère refusée, enregistrement incomplet refusé avant création de fichiers, hash du JSON du host vérifié sur les octets effectivement lus. Enregistrement et démarrage réels avec publication signée `NOT_TESTED`. |
| Suite des gardes de maintenance MSI et lecture locale SCM | 26 assertions sur la décision et le séquencement WiX, puis prévol Windows en lecture seule | `PASS` pour les assertions et les commandes locales `preflight` et `uninstall` sans mutation. Installation, réparation et désinstallation natives avec rôles enregistrés `NOT_TESTED`. |
| Cycle rapide du 25 novembre après intégration de l'enregistrement | Trois suites locales | `PASS` en 8,52 s. [Rapport JSON](evidence/v1-local-20261124/qualification-rapide-scm-20261125.json). |
| Tentative de construction serveur 1.0.32 à partir de `486e057d` avec audit de neutralité | Filière MSI locale | `BLOCKED_EXTERNAL` au contrôle préalable du signataire. La chaîne du signataire historique porte un marqueur d'environnement et le second certificat échoue au contrôle de confiance ou de révocation. [Preuve du contrôle de signature](evidence/v1-local-20261124/neutralite-signature-serveur-1032.md). |
| Scénarios obligatoires du §11.1 | `REAL_ENVIRONMENT` pour les scénarios physiques | `NOT_RUN`. Aucun verdict de bout en bout attribué à partir des tests locaux. |

Limites du lanceur rapide. Le lancement du test se fait après rattachement à un objet de tâche Windows, qui arrête les descendants à échéance. Le budget réserve du temps au nettoyage et au JSON. L'empreinte de la DLL d'entrée identifie l'artefact testé. Le build et ses dépendances restent à attester. Les opérations de préparation et d'écriture dépendent du système et restent hors watchdog indépendant.

Cartographie Graphify locale en trois sous-ensembles, code Rust, serveur et client Windows, dans `.tmp/mission-integrale-20261124/`. Ce relevé structurel couvre ces sous-ensembles de sources. Les archives documentaires et le reste des scripts sont à inventorier. La politique d'exécution a bloqué le déplacement des caches et le nettoyage récursif demandé pour les sorties de compilation du relais, puis pour la publication temporaire `ingress-host-layout`. Ces fichiers restent hors Git.

### Installateurs déjà présents

Lecture des artefacts existants le 24 novembre, avec `Get-FileHash` et `Get-AuthenticodeSignature`. Les deux signatures ont le statut Windows `Valid`. L'installation et la qualification de ces binaires restent à évaluer dans la campagne V1.

| Artefact | Octets | SHA-256 |
| --- | ---: | --- |
| Client 1.0.8 x64 | 104677376 | `fcb2970f4cc00145f55d25ea2972ffb9f07760355f20eae0d50cb629f4582c32` |
| Serveur 1.0.31 x64, recette interne | 236818432 | `f3ad37464d5a778079d601c6e5d1b94bbf906d3c1a7244319e68d4eacb3f237e` |

### Travaux suivants

Le 25 novembre à 00 h 11 (Europe/Paris), l'inventaire en lecture seule sur `KERMARIA-SRV-01.home.bzh` a confirmé que `KVP-SPEED8` est un commutateur privé. Les invités `KVP-SPEED8-CLIENT-20261110`, `KVP-NATIVE-WIN-GW-20261110` et `KVP-SPEED8-SERVER-20261110` ont chacun un seul adaptateur sur ce commutateur et sont arrêtés. Le serveur Speed8 est historiquement un invité Linux. `KVP-MANAGED-CTRL-LAB` est également arrêté et possède une seconde carte sur le commutateur externe `vSwitch-VM`. Exclure cet invité des essais isolés dans cet état. La topologie à deux serveurs Windows et la qualification native restent `NOT_RUN`.

Le client Speed8 et la passerelle Windows disposent chacun d'un point de contrôle identifié. Le démarrage ciblé du client Speed8 et l'accès par le helper approuvé ont donné un prévol natif `PASS` pour l'accès invité. L'OS observé est Windows Server 2025 Standard build 26100, avec une seule carte Hyper‑V physique et zéro route IPv4 par défaut. L'installation présente est Kermaria VPN 0.8.4. Les deux adaptateurs Kermaria observés sont déconnectés et aucun listener 443/9443 n'a été observé. Après le prévol, l'invité a été arrêté normalement et son état `Off` a été confirmé. La suite exige deux rôles serveur Windows, un client Windows 11 isolé et une vérification séparée de panne d'hyperviseur. Les scénarios de connexion V1 restent `NOT_RUN`.

1. Prévoir plusieurs identités explicites par point d'entrée partagé et étendre la configuration du parcours Ethernet direct. Vérifier la bascule sur de vraies sessions VPN mTLS avec des clés distinctes.
2. Avec une chaîne de signature neutre autorisée, produire le candidat serveur puis vérifier l'enregistrement et la maintenance SCM/MSI dans le banc autorisé. En parallèle, raccorder les rôles exclusifs et la génération aux opérations HA durables, puis éprouver le canal mTLS sur deux nœuds, la VIP, les partitions, la reprise et les sondes applicatives.
3. Vérifier l'environnement Windows de recette, l'accord sur ses interfaces isolées et la filière de signature avant les essais concernés.
