# État du projet — 27 novembre 2026

Référence examinée : `0836d285` sur `main` dans la racine officielle. Les travaux locaux hors référentiel ont été conservés. Audit de sources, contrôles locaux et lecture de preuves historiques. Les scénarios complets de la [recette](ACCEPTANCE_TESTS.md) restent `NOT RUN` pour cette intégration. Les résultats partiels ci-dessous précisent leur portée.

## Constats sur le code

- **Création et admission Password.** [HubAccountEditor](../../server/web/src/HubAccountEditor.tsx) envoie le mot de passe pour le mode standard et réserve l’empreinte au mode combiné. [CommercialIdentityApi](../../server/control-api/Kermaria.ControlApi/CommercialIdentityApi.cs) reçoit la modification. [LocalHubAccounts](../../shared/Kermaria.Configuration/LocalHubAccounts.cs) applique les droits du compte et du groupe par hub et par mode. Les nouveaux mots de passe utilisent [Argon2id](../../shared/Kermaria.Configuration/LocalPasswordHash.cs). Les anciens enregistrements PBKDF2 restent lisibles. [DirectEthernetSession](../../windows/client/Kermaria.Agent/DirectEthernetSession.cs) établit TLS 1.3 et vérifie le serveur. Le [broker](../../server/control-api/Kermaria.ControlApi/CommercialDirectoryAuthenticationApi.cs) et [son client moteur](../../crates/kvp-server/src/directory_broker.rs) vérifient l’identité. Les droits signés effectivement chargés par le moteur restent nécessaires pour l’admission.
- **Droits et révocation.** Le [parcours d’administration](../REFONTE_ADMINISTRATION_COMMERCIALE.md) distingue configuration enregistrée, revue métier, publication et état moteur. [CommercialLocalRightsPublication](../../server/control-api/Kermaria.ControlApi/CommercialLocalRightsPublication.cs) prépare et confirme les droits. [EngineLocalRightsApplication](../../server/control-api/Kermaria.ControlApi/EngineLocalRightsApplication.cs) reprend leur application. [LocalSessionAccess](../../crates/kvp-server/src/local_session_access.rs) participe à la réévaluation des sessions actives. Le choix initial explicite d’un réseau autorise la préparation du premier accès Ethernet. Le pont physique reste une action distincte.
- **Protection et renouvellement.** L’assistant [EngineConfigurationWizard](../../server/web/src/EngineConfigurationWizard.tsx) guide la mise en service. [CommercialAutomaticRenewal](../../server/control-api/Kermaria.ControlApi/CommercialAutomaticRenewal.cs) prévoit le renouvellement délégué à droits constants, avec état moteur et publication exacte. La garde locale et la [garde indépendante](../../server/control-api/Kermaria.CommercialHost/CheckpointCustodianAuthority.cs) ont des conditions distinctes. L’application, l’expiration et la reprise doivent être exercées sous les garde-fous du mode déployé.
- **Autres capacités.** AD individuel et groupes, RADIUS/1.1 sur TLS, certificat signé, ponts access/trunk, export de profils Ethernet et L3, commandement HA et frontal VIP ont des chemins dans le dépôt. Les limites de ces chemins et leurs preuves respectives sont détaillées dans le [plan](CONFORMANCE_PLAN.md).

## Contrôles exécutés le 27 novembre

| Contrôle local | Résultat | Limite |
|---|---|---|
| Suite `scripts.test` de `server/web/package.json`, arguments rejoués directement avec `node.exe` 24.19.0 | `PASS`, 142 réussis, 0 échec | Contrats et présentation Web. Le lanceur npm de la session ne résolvait pas Node dans son sous-processus. |
| `dotnet run --project shared/Kermaria.Configuration.Tests/Tests.csproj -- --local-passwords` | `PASS`, Argon2id, compatibilité, changement du mot de passe, ancien secret et génération de session | Test de composant. |
| Même projet .NET, suite générale avec un dossier de fixture temporaire | `BLOCKED`, arrêt à l’ouverture du stockage, `Untrusted access to storage/credential` | Le contrôle produit vérifie aussi les ACL des répertoires parents. Aucun verdict sur les tests restés inaccessibles. |
| `cargo test --locked -p kvp-server --test local_password_tls_loopback` | `PASS`, 1 réussi, 0 échec, 1 ignoré | TLS et transit de trames en boucle locale avec authentificateur de test. Le scénario utilisant la politique exportée du compilateur nécessite une fixture dédiée. |

Les builds de ces commandes utilisaient des répertoires temporaires dédiés. L’audit structurel Graphify a couvert 1 548 sources suivies, avec extraction partielle signalée pour sept fichiers. Les contrats non couverts par l’extraction ont été examinés via les sources et les rapports cités. Le graphe est un index de navigation local.

## Preuves archivées à portée limitée

- **Droits locaux sur moteur Windows 1.0.26, 22 novembre.** L’API et la console distinguaient le droit enregistré et la révision appliquée. Le moteur de qualification a annoncé la nouvelle révision après redémarrage. Le port de l’essai n’avait pas de règle de trafic. [Recette G3](../evidence/g3-srv25-20261122/RECETTE.md)
- **AD L2 sur TLS/TCP, 23 novembre.** Une session avec client installé, bail DHCP et réponses de la passerelle a été observée sur le pilote SRV-25. La note de travail contient également des mesures directionnelles et des limites. Cette preuve porte sur AD et un trajet précis. L’état actuel des services et de la publication WAN n’a pas été contrôlé lors de l’import. [Note de qualification du pilote](../evidence/srv25-1028-wan-20261123/PREPARATION.md)
- **Boucle TLS et certificats.** Des essais antérieurs relient le premier VLAN issu du compilateur au moteur et exercent l’admission puis la révocation d’une session par certificat signé. La recette sur service Windows installé reste ouverte. [État du parcours commercial](../REFONTE_ADMINISTRATION_COMMERCIALE.md)
- **MSI et signature.** Le 1.0.30 a un rapport de mise à niveau ciblé. Le contrôle du 24 novembre documente une signature interne valide mais un échec de neutralité du signataire, ainsi qu’un second candidat dont la chaîne ou la révocation ne pouvait être validée. Il faut requalifier la filière sur le candidat effectivement livré. [Mise à niveau](../evidence/server-upgrade-1030-20261124/RECETTE.md) · [Contrôle de signature](../evidence/v1-local-20261124/neutralite-signature-serveur-1032.md)
- **HA, 25 novembre.** Cession d’une VIP sur deux invités Windows et exercices SCM de gestion et de partition, avec écho TCP. Le transfert d’un client VPN avec trafic, deux installations produit et la perte d’un hôte restent à qualifier. [Autorité HA](../HA_AUTORITE_V1.md) · [Suivi V1](../SUIVI_MISSION_V1.md)

## Photographie reçue avec l’archive

Observations des échanges et des captures antérieures à l’examen du dépôt.
- 18/11 : Npcap 1.90 installé sur SRV-25 ; SSTP toujours en écoute TCP 443, selon le compte rendu. CAB KVD2 0.8.1.2 x64 préparé, non signé/non soumis ; aucun certificat EV utilisable trouvé sur RDC-07 à ce moment.
- 18/11 : orientation vers TAP-Windows6/Wintun, état réel de l'intégration et de la qualification à vérifier.
- 25/11 : capture montrant une page de politiques signées avec des champs techniques et une mention selon laquelle la signature ne configure pas automatiquement le moteur.
- 26/11 : capture montrant un formulaire de création d'utilisateur exigeant une empreinte SHA-256 mTLS. Le propriétaire a explicitement rejeté cette exigence globale.
- 26/11 : capture montrant une page avancée avec dernière révision 2, checkpoint 1, politique expirée le 24/11 et observation moteur indisponible. Ces états étaient visibles sur la capture ; leurs causes, l'environnement et leur état présent restent à vérifier.

## Journal à tenir
Pour chaque chantier significatif : date, commit/version, cible, actions, résultats vérifiés, preuves, blocages, prochaine action, décision requise. Distinguer le réalisé du prévu. Ne pas modifier la vision produit sans accord explicite.

**27 novembre · Message de conflit du MSI client (OPS-01).** Sur le poste observé, seul `KermariaVpnClientUpdater` était présent parmi les cinq services surveillés. Il était arrêté, son exécutable était absent et Windows Installer ne retournait aucun produit pour les trois familles MSI recherchées. Le MSI indique désormais le nom du service détecté et l’action à suivre selon qu’un client apparaît ou non dans les applications installées. Le refus d’écraser un service dont la propriété est inconnue reste applicable. Les cinq messages et leurs conditions ont été vérifiés dans les tables d’un MSI de fixture compilé avec WiX 5.0.2. L’affichage sur un MSI signé et le traitement du service résiduel sur le poste restent à vérifier. Le poste a été inspecté en lecture seule.

**27 novembre · Retrait du service résiduel sur RDC-07.** Après accord du propriétaire, export de la clé du service et demande de suppression avec `sc.exe delete KermariaVpnClientUpdater`. Windows a marqué le service pour suppression. La fermeture de la console Services a permis de la terminer. `sc.exe query KermariaVpnClientUpdater` a renvoyé `1060` et les cinq clés de service surveillées par le MSI étaient absentes lors du contrôle local. L’installation du client n’a pas été relancée dans ce lot.

Prochain jalon : exécuter le lot P0 du [plan de conformité](CONFORMANCE_PLAN.md) sur des Windows isolés avec les candidats MSI identifiés. Retenir les défauts reproduits comme entrées du prochain lot de développement.
