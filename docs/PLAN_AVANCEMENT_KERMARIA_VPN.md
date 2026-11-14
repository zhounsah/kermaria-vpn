# PLAN D'AVANCEMENT KERMARIA VPN

**Référence unique — 14 novembre 2026, 12 h 02 (Europe/Paris).**
**Branche :** `feat/ssl-tls-primary-20261114` — base de pilotage `399bc16e`, livraison native de référence `83d02e91` ; lots ultérieurs consignés ci-dessous.
**Verdict : PARTIAL / NO-GO VPN natif Windows.** Le TLS 443 et le canal WSS de gestion fonctionnent, mais aucun tunnel de données Windows admis avec trafic bidirectionnel n'a été qualifié.

Ce document réunit plan et avancement G0–G8. Il remplace comme document de pilotage actif `PLAN_EXECUTION_SSL_TLS_20261114.md` et `PLAN_PHASES_11_12_20261113.md`. Le rapport `RESULTATS_G0_G8_SSL_TLS_20261114.md` reste la **source des preuves détaillées**. Les anciens fichiers ne doivent pas être utilisés comme états actuels sans relecture.

## Décisions d'architecture

- Transport principal : **TLS 1.3/TCP 443**, mTLS X.509 AD CS, CRL, fabric L2/L3, hubs virtuels et ACL. QUIC/UDP est conservé sans développement actif ni repli implicite.
- LAB : `KVP-MANAGED-CTRL-LAB` (198.18.10.1) et `KVP-SPEED8-CLIENT-20261110` (198.18.10.2) sur vSwitch privé `KVP-SPEED8`. VM serveur Linux et passerelle Windows inutilisées **Off**.
- Ne pas modifier SRV-24/25, SoftEther, AD CS, VLAN/GPO/DNS/pare-feu de production. Phase 10 WDK/NDIS et signatures gelées. Ne jamais contourner un refus du signataire Rust rev3.
- Ne jamais déclarer PASS VPN sur un handshake TLS, une réponse Web, un statut `Running` ou des trames synthétiques.

## Baseline vérifiée

- Certificats machines P-256 **90 jours**, expirent le **12 février 2027 à 09 h 26** ; clés non exportables prouvées utilisables sous SYSTEM ; rotation WSS 5089 effective, révision 10.
- CRL AD CS : base **3 mois** (14/02/2027 21 h 19), delta **1 mois** (14/12/2026 21 h 19), LDAP SRV-17/18/19 et VM contrôlés.
- TLS 1.3/mTLS/ALPN `kermaria/3` sur TCP 443 entre VM observé (19 paquets), mais **diagnostic sans admission retiré** après l'essai. Agent Windows `speed8-l3` préparé, état **Idle**, pas d'IP VPN.
- Politique de données Rust rev2 signée mais expirée, ancien client révoqué ; rev3 approuvée indisponible. L'approbation Web/mTLS n'accorde pas de droits dataplane.
- Campagne déjà acquise : **202 tests Rust réussis, 4 ignorés ; Web 68/68 ; builds Rust et agent Windows réussis**. Éviter les re-tests globaux inchangés.

## Matrice G0 à G8 — verdict réel, manque et preuve de sortie

| Gate | État vérifié | Pour le clôturer réellement |
| --- | --- | --- |
| **G0 — Certificats/mTLS** | **PASS gestion native** : X.509 90 jours, clés SYSTEM, CRL, WSS 5089, révision 10 | Conserver tests négatifs et surveillance, sans requalifier les autres étapes par déduction |
| **G1 — Tunnel TLS 443** | **BLOCKED_EXTERNAL pour l'admission** ; PASS_TLS_NATIVE conservé ; contrôle CRL Windows par nouvelle session raccordé/testé sur fixtures locales | Lancer le vrai serveur de données TLS 443, politique courante admise, trafic authentifié vers le fabric, actualisation et révocation fail-closed natives |
| **G2 — Windows L3 / Wintun** | **BLOCKED_EXTERNAL** : agent/profil présents, état Idle, pas d'IP VPN | Politique Rust approuvée et signée, profil local valide ; IP, routes et DNS split, ICMP/TCP/UDP bidirectionnels, retrait OS exact |
| **G3 — Web/API/agent/moteur** | **PARTIAL** : rotation CAS, Web et révision 10 observée, ancien client refusé | Même identité, hub, ACL, révision signée et accusé réel du moteur VPN, non uniquement du canal de gestion |
| **G4 — Always On** | **PARTIAL** : reconnexion WSS ; arrêt géré borné et propriété conservée si nettoyage incertain, régressions sur doubles | Boot avant session, rupture/reprise du VPN TLS, nouvelle authentification, refus certificat révoqué, état OS Connected réel, rollback et réconciliation durable |
| **G5 — L2, hubs et ACL** | **PASS_LOOPBACK seulement** : fabric Rust et isolation testés, pas Windows Ethernet | ARP/trames bidirectionnelles via interface native, hubs/ACL, refus inter-hubs, VLAN selon besoin, pilote NDIS déjà admissible |
| **G6 — HTTP CONNECT / WSS données** | **PARTIAL_CODE** : CONNECT raccordé au profil ; flux binaire WS borné et client WSS de données compilés, non activés ; aucune déduction depuis WSS gestion | Politique du profil proxy approuvée, routes OS et trafic VPN via proxy réel, auth 407 si nécessaire ; raccordement et TLS/mTLS/admission du WSS **données** à tester ensemble |
| **G7 — HA / performance** | **NOT_TESTED natif** : HA simulée, débit VPN Windows inconnu | Deux nœuds et témoin indépendants, quorum/fencing, failover du VPN TLS, iperf3 dans les deux sens, RTT/CPU/pertes |
| **G8 — Packaging / OpenVPN / SSTP** | **NOT_TESTED** : pas de MSI nouveau qualifié ni passerelles intégrées | MSI signé et éprouvé, upgrade/rollback; OpenVPN et SSTP réellement interopérables comme passerelles séparées |

**Phases 11/12 : restent ouvertes.** G0 est validé pour la gestion, pas pour le transport de données. Aucune clôture des autres gates sans preuve `PASS_NATIVE_E2E`. La phase 10 suspendue reste une dépendance explicite des validations NDIS et de l'aptitude à la production.

## Dépendances et ordre de réalisation — tous les points restent au programme

**P0 — Réparer l'admission (bloque G1/G2/G3/G4/G7).** Documenter le refus déjà observé du **signataire Rust rev3** et solliciter exclusivement sa filière d'approbation légitime. Obtenir une nouvelle politique de données signée, monotone, attachée à l'identité cliente renouvelée, au hub `speed8-l3`, aux ACL et à l'historique de révocation ; renouveler aussi l'autorisation locale du profil. **Ne pas contourner un refus par un autre compte/hôte, une clé de test ou une politique synthétique.** Si cela reste refusé, marquer `BLOCKED_EXTERNAL` et continuer les tâches indépendantes.

**Lot P0-REQ validé à 11 h 23.** L'utilisateur confirme le point historique `kvp-port-change-approve-lab` (`DEMONSTRATION_RC1_RUST_SPEED8.md`) mais aucun opérateur/service actuellement autorisé ; pas de nouvelle sollicitation tant que cet état ne change pas. La [proposition publique non soumise et non signée](evidence/plan-g0-g8-20261114/p0/approval-request.json) lie la base rev2 vérifiée, la demande de révision suivante, les deux certificats 90 jours, les liaisons 800/801, les MAC/VLAN et ACL existants, toutes les révocations antérieures et le hash typé du profil installé `83A6FE66BF61C13BAB81DDB6668608EB9D7200E9EBD10E5C2632413230766979`. Ce document n'est ni une politique admissible ni une autorisation. Aucune clé ou journal privé ouverts, aucun signataire lancé. Contrôle reproductible : `python lab/ssl-tls/prepare_data_approval_request.py --check`.

L'autorisation locale actuelle a expiré le 13/11 à 06:49:58 UTC ; la feuille publique du contrôleur 90 jours n'est pas présente dans `TrustedPeople` du client, magasin exigé par ce bootstrap distinct. Ces [prérequis mesurés](evidence/plan-g0-g8-20261114/p0/local-authorization-prerequisites.json) sont consignés pour la filière autorisée ; aucune confiance locale ni autorisation n'a été modifiée. G1/G2 restent BLOCKED_EXTERNAL pour l'admission. P2 se poursuit indépendamment.

**P1 — Tunnel Windows authentifié (G1 → G2 → G3).** Prévol des deux VM et checkpoints existants, démarrer le **serveur VPN réel TLS/TCP 443** dans le LAB, puis authentifier le client avec la politique approuvée. Vérifier interface Wintun, IP VPN, routes/DNS, ICMP, TCP et UDP bidirectionnels, ACL, compteurs moteur, signatures et état effectif Web/API. Déconnexion et retrait exact des changements. Aucun serveur de diagnostic « refuse tout » ne vaut réussite de G1.

**P2 — Travaux indépendants pendant P0 (G4/G5/G6).** Intégrer HTTP CONNECT au profil utilisateur et exclusions de routes, puis tests sur proxy authentifié; WSS de données reste une implémentation distincte de WSS gestion. Renforcer tests Always On, états, annulation, nettoyage, et ACL/hubs sur le fabric. La recette L2 Windows NDIS dépend d'un pilote autorisé : **ne pas rouvrir la phase 10 implicitement**.

**Lot G6-CONNECT validé à 11 h 28.** Le profil peut définir `HttpProxy: { Address: IPv4, Port: ushort }`, sans découverte ni identifiants. La propriété nulle est omise : les hashes/signatures des anciens profils restent inchangés ; ajouter un proxy change le hash à approuver. Le chemin physique et la route d'exclusion utilisent le proxy, tandis que CONNECT, le nom TLS, la chaîne, la révocation et l'ALPN restent ceux de la cible VPN. Conflits multi-cartes et recouvrement des routes incluent le proxy ; ses adresses locale/pair VPN sont refusées aussi en standalone. Les retries conservent le proxy ; 403/407 et timeout CONNECT sont terminaux sans tentative directe. Build `-warnaserror`, sélection/matrice et helper sur sockets/TLS synthétique passent ([preuves](evidence/plan-g0-g8-20261114/g6/)). Aucun profil VM ni route OS modifiés, aucun trafic VPN/proxy authentifié qualifié. G6 reste PARTIAL ; WSS données est le lot suivant.

**Lot G4-STOP validé à 11 h 38.** Un arrêt libérait toutes les tâches terminées, y compris en échec, sans observer leur nettoyage OS. La régression a échoué sur ce comportement puis passé après correction. L'annulation et l'attente sont désormais bornées ; les réservations restent détenues si l'observation est fausse/inconnue ou l'annulation non coopérative. Le contrôleur ne masque plus le timeout ni un drainage Ethernet non confirmé : audit `managed_shutdown_cleanup_unconfirmed` et erreur propagée. Tests de quatre cas sur doubles, suite Always On, contrats de connexion gérée et build `-warnaserror` réussis ([preuves](evidence/plan-g0-g8-20261114/g4/)). Aucun adaptateur, service ou réseau réel touché par ces tests ; pas d'activation Always On ni preuve de réconciliation durable après arrêt du processus.

**Lot TLS-CRL validé à 11 h 49.** Après le handshake TLS actif Windows et avant tout octet d'admission, CryptoAPI doit confirmer la chaîne directe exacte vers la racine configurée et les empreintes des contextes CRL réellement utilisés. Un moteur à racine exclusive et magasin mémoire évite toute installation de CA dans l'OS. `FreshestCRL` annoncé par leaf, racine ou base impose une delta ; absence, expiration, révocation et contexte différent sont refusés. Le budget est de 3 secondes et 4 appels natifs simultanés ; un appel en retard garde son permis jusqu'au retour. La fonction QUIC historique reste inchangée. La sonde native CryptoAPI avec DER publics synthétiques, les sockets TLS avec delta et les 13 tests TLS antérieurs passent ([preuves](evidence/plan-g0-g8-20261114/tls-crl/)). **Ce n'est pas une preuve AD CS/VM/VPN** : chargement delta dans la factory serveur, rechargement protégé, révocation des sessions existantes et ancrage anti-rollback indépendant restent à raccorder/qualifier. Les anciennes configurations AD CS annonçant une delta sans la fournir échouent fermées sur les nouvelles sessions Windows.

**Lot G6-WS-STREAM validé à 11 h 55.** Un flux binaire WebSocket conserve le codec existant, recompose les fragments, segmente les grandes écritures en messages ≤64 Kio et refuse texte, dépassement et annulation avec fermeture. Les échanges et le codec bidirectionnel sont testés sur vraies sockets **WS loopback en clair**. Le client WSS distinct utilise `/kermaria/data/v1` et `kermaria-data-v1`, TLS 1.3, nom/chaîne/révocation en ligne, vérification fraîche obligatoire et admission KVP3 avant de retourner un transport. Son filtre vérifie le `SslStream` observable et mutuellement authentifié ainsi que le certificat client réellement présenté ; un flux inobservable est refusé. Ces décisions sont testées sur valeurs synthétiques, **pas par un handshake WSS réel**. Build réussi et [preuves de portée limitée](evidence/plan-g0-g8-20261114/wss-stream/) ; aucun profil/factory activés, aucun endpoint de données WSS installé. Le raccordement de profil et la recette TLS/mTLS/WSS/admission complète restent les prochains travaux, G6 PARTIAL.

**Lot TLS-DELTA-FACTORY validé à 12 h 02.** `KVPN_LAB_CLIENT_DELTA_CRL` et `KVPN_ACTIVE_CLIENT_DELTA_CRL` raccordent une delta DER explicite à la factory TLS et au contrôle par session. Fichier régulier borné à 1 Mio, base requise, reparse/symlink du dernier composant refusés ; protection des parents/TOCTOU complète non revendiquée. Les configurations existantes ne sont pas réécrites. Delta explicite et QUIC activé sont incompatibles au chargement et à l'application d'une nouvelle configuration ; sans delta, le comportement historique reste inchangé. Tests : deux factory, deux fabric et cinq tests binaires réussis (un actif ignoré faute de PKI externe), scénarios delta valide/absente/révoquante/expirée/malformée sur TLS/CryptoAPI avec PKI synthétique ([preuves](evidence/plan-g0-g8-20261114/tls-crl-factory/)). Le cas de lien symbolique n'a pas pu être exercé : création refusée par Windows, erreur 1314 ; aucune protection n'a été changée. La delta reste un snapshot du listener, sans rechargement ni révocation des sessions existantes qualifiés. Aucun lancement de serveur de données ni signature, aucun PASS VPN.

**P3 — Qualification complète (G4/G5/G7/G8).** Quand le VPN est réellement connecté, tester reconnexion après coupure et boot, révocation et CRL indisponibles, L2 natif, HA avec deux nœuds et témoin indépendants, fencing anti-split-brain, débit iperf3, CPU, RTT et pertes. Ensuite packaging, mises à jour/rollback et interop réelle OpenVPN/SSTP, qui ne parlent pas nativement le protocole TLS propriétaire. Pas de déploiement production sans levée explicite du gel phase 10 et décision GO séparée.

## Méthode Codex / économies de tokens

- **Deux sous-agents simultanés maximum**, périmètres de code disjoints; orchestrateur responsable de l'intégration et des commits.
- Un ticket = **modification effective, test ciblé, preuve, commit et statut du gate**. Éviter les nouveaux rapports si aucune donnée n'a changé.
- Réutiliser la campagne Rust 202/4 et Web 68/68. Tests globaux une fois en fin de lot de code modifié; ne pas relire les 300 Ko d'`ETAT_IMPLEMENTATION.md` ni recompiler sans hypothèse technique.
- Après **deux refus identiques d'autorisation**, enregistrer le blocage et basculer sur le prochain gate indépendant. Ne jamais contourner les contrôles de sécurité ou des suppressions refusées `blocked by policy`.
- Aucune clé privée, PFX ni secret dans Git/logs. Aucune prétention de résultat E2E sur mocks, handshake ou traces directes.

## Journal de livraison

| Référence | Résultat | Priorité suivante |
| --- | --- | --- |
| **14/11 10 h 55 CET — `83d02e91`** | PKI/mTLS G0 PASS_MANAGEMENT; TLS 443 test natif partiel; G2 bloqué politique; G3–G8 non terminés | **P0 : autorisation légitime rev3; P1 : G1/G2 trafic Windows; parallèlement P2 : G6 et sécurité Always On** |
| **14/11 11 h 23 CET — P0-REQ, ce lot** | Demande publique et prérequis réels validés ; approbation légitime indisponible confirmée par l'utilisateur ; aucun appel au signataire | **G1/G2 admission BLOCKED_EXTERNAL ; P2 CONNECT par profil et validation CRL TLS** |
| **14/11 11 h 28 CET — G6-CONNECT, ce lot ; P0 `6685f8af`** | CONNECT opt-in raccordé au profil, chemin physique/exclusion, compatibilité de hash et refus sans repli testés ; aucune recette VM proxy | **P2 : flux WSS données distinct et observation CRL base/delta Windows ; P0 inchangé** |
| **14/11 11 h 38 CET — G4-STOP, ce lot ; CONNECT `84900854`** | Propriété de session conservée après nettoyage incertain, annulation bornée, erreur d'arrêt remontée ; régression rouge/verte et suites ciblées réussies sur doubles | **P2 : WSS et validation CRL TLS par session ; G1/G2 admission toujours BLOCKED_EXTERNAL** |
| **14/11 11 h 49 CET — TLS-CRL, ce lot ; arrêt `bbfa96b0`** | CryptoAPI réel sur fixtures locales et sessions TLS loopback : base/delta effectivement utilisées, refus avant admission ; aucun magasin OS ni chemin QUIC modifiés | **P2 : factory serveur delta et WSS données ; aucune admission réelle sans P0** |
| **14/11 11 h 55 CET — G6-WS-STREAM, ce lot ; CRL `76c88c87`** | Flux WS binaire/codec testé sur sockets ; client WSS strict compilé, sans activation ni revendication TLS native | **P2 : URI WSS au profil/chemin physique et factory serveur CRL ; G1/G2 toujours BLOCKED_EXTERNAL** |
| **14/11 12 h 02 CET — TLS-DELTA-FACTORY, ce lot ; WS `c399801f`** | Delta chargée par les vrais binaires/factory TLS, configurations préservées, mixte QUIC+delta refusé ; tests ciblés réussis sur fixtures | **P2 : raccordement WSS et rechargement protégé ; P0 inchangé, P1 admission bloquée** |
| Prochain commit | **À remplir uniquement après exécution réelle** : commit, date, essais, preuves, verdicts G0–G8 | Mettre à jour ici avant d'annoncer une étape finie |

**Références de preuve :** `docs/RESULTATS_G0_G8_SSL_TLS_20261114.md` et `docs/evidence/certs90-g0-g8-20261114/`. Contexte : `docs/REORIENTATION_SSL_TLS_20261114.md`. Consignes de sécurité prioritaires : `AGENTS.md`. Les anciens plans sont archivés comme sources de contexte.
