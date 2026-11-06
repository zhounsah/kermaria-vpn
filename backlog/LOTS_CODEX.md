# Backlog de réalisation — lots autonomes pour Codex

> **Sprint 12.6, pilote `a407f3c` :** bail d'admission WireGuard borné et revalidé sous autorité externe obligatoire. Suite pilote WSL : 74 tests réussis, cinq opt-in ignorés ; tests d'autorité sur doubles, aucune admission ni connexion produit. L'autorité indépendante, la possession native et la réservation globale manquent ; `authorize_provider` refuse toujours WireGuard. [Contrat](../crates/kvp-wireguard/ADMISSION.md), [bilan](../docs/SPRINT12_5_12_7_RESULTATS.md). **NO-GO produit ; 10E suspendue.**

> **Sprint 12.5, pilote `acbffe9` :** prévol Rust Windows du vrai Community renforcé (handles épinglés, pin SHA-256, PE AMD64, Authenticode cache local, Job et listener réservés), toujours sans création de processus ni HOLD réel. La suite pilote Windows `--all-features` passe **61 tests** ; format et Clippy strict passent. Le banc Windows opérateur a un tunnel natif, mais le chemin Rust et l'admission moteur/API restent fermés faute de qualification des dépendances et du canal management. [Contrat](../crates/kvp-openvpn/WINDOWS_RUST_HELD_20261106.md), [bilan](../docs/SPRINT12_5_12_7_RESULTATS.md). **NO-GO produit, 10E suspendue.**

> **Sprint 12.5, pilote `06527ef` :** banc OpenVPN Community natif Windows 11 ↔ Windows Server 2025 sur deux VM DEV privées : TLS 1.3, TUN/L3 TAP, ICMP **3/3 dans chaque sens**, mauvais pin rejeté et retour ciblé au baseline. Les certificats auto-signés étaient éphémères et séparés de la PKI Kermaria ; aucune identité produit, admission, supervision Rust Windows ou API `Connected`. Les deux premiers essais de lecture de journal sont des échecs documentés, les positifs 03/05 et le négatif 04 sont distingués. [Rapport](../crates/kvp-openvpn/WINDOWS_NATIVE_LAB_20261106.md), [bilan](../docs/SPRINT12_5_12_7_RESULTATS.md). **GO banc Windows seulement ; produit et 12.6–12.7 NO-GO, 10E suspendue.**

> **Sprint 12.5, pilote `8b163bf` :** Community Windows 2.7.8-I002 officiel vérifié et installé sur les deux VM DEV privées, `--version` code 0, TAP signé présent/déconnecté, profils et processus de tunnel absents. Collecteur PowerShell natif consultatif testé sur serveur ; WPF refuse son module par stratégie `Restricted`, sans contournement. Aucun tunnel Windows. Deux nouveaux checkpoints préinstallation restent disponibles ; le rollback a été démontré avant pose du MSI, pas après. [Rapport](../crates/kvp-openvpn/WINDOWS_DEV_QUALIFICATION_20261106.md), [bilan](../docs/SPRINT12_5_12_7_RESULTATS.md). **Priorité : relier autorité et cycle natif Windows au moteur ; NO-GO produit, 10E suspendue.**

> **Sprint 12.5, pilote `842de0f` :** vrai tunnel OpenVPN Community 2.7.8 activé par le contrôleur Rust de banc, sous grant signé `LAB_ONLY`, avec TLS 1.3, TUN/L3, ICMP bidirectionnel 2/2 et teardown observés. Sur le pilote : 38 tests avec toutes les features et deux tests natifs opt-in réussis, dont 20 défauts et rollbacks. Python prépare la topologie et applique les routes du banc ; aucune autorité Kermaria indépendante, révocation, ACL/routes/DNS produit, API ou `Connected` provider. [Contrat](../crates/kvp-openvpn/RUST_ACTIVE_LAB.md), [bilan](../docs/SPRINT12_5_12_7_RESULTATS.md). **12.5 produit et 12.6–12.7 toujours NO-GO ; 10E suspendue.**

> **Sprint 12.5, pilote `d4fab2b` :** cycle Rust partagé du backend OpenVPN Linux intégré et vérifié sur le pilote : 34 tests avec toutes les features et un banc natif opt-in réussi dans trois modes, avec deux vrais processus OpenVPN par mode maintenus en HOLD puis récoltés. Ce chemin n'active ni TUN ni TLS ; le trafic TUN/TLS/ICMP acquis au banc précédent reste piloté par Python. Accès distant Hyper-V à SRV-01 et accès invités DEV en lecture seule confirmés, sans installation de provider. [Contrat](../crates/kvp-openvpn/RUST_SUPERVISOR_LAB.md), [bilan](../docs/SPRINT12_5_12_7_RESULTATS.md). **Priorité suivante : admission signée et contrôles de ressources permettant un premier provider intégré ; produit NO-GO, 10E suspendue.**

> **Sprint 12.5, pilote `f4cf683` :** banc OpenVPN Community 2.7.8 natif TUN/L3 en trois namespaces Linux neufs, TLS 1.3, deux routes privées `/32`, ICMP 2/2 dans chaque sens et teardown vérifié. Sur le pilote, 26 tests ordinaires avec toutes les features et deux tests natifs opt-in réussissent ; le second couvre sept défauts et leurs rollbacks. Certificats feuilles auto-signées éphémères sur tmpfs, sans CA ni PKI Kermaria ; contrôleur Python de test distinct du superviseur Rust. Aucun provider OpenVPN produit ou `Connected` Kermaria. [Contrat](../crates/kvp-openvpn/NATIVE_TUN_LAB.md), [bilan](../docs/SPRINT12_5_12_7_RESULTATS.md). **Admission produit NO-GO ; 10E suspendue.**

> **Sprint 12.6, pilote `849015a` :** le banc Linux WireGuard lie désormais ses deux clés `wg` réellement générées à deux grants Kermaria signés et au registre local verrouillé avant de configurer la topologie native `LAB_ONLY`. Sur le pilote, 54 tests unitaires et 7 intégration passent ; les deux nouveaux essais opt-in observent deux handshakes, ICMP bidirectionnel, démontage vérifié et neuf rollbacks de défauts. L'émetteur, les certificats et l'ancre des essais sont des fixtures ; aucune session mTLS ni admission produit. [Contrat](../crates/kvp-wireguard/POLITIQUE_LAB_NATIVE.md), [bilan](../docs/SPRINT12_5_12_7_RESULTATS.md). **WireGuard reste refusé par le serveur ; 10E suspendue.**

> **Sprint 12.4, pilote `c92ac24` :** corrélation diagnostique du GUID et du couple utilisateur/domaine issus du même `RAS_CONNECTION_EX` que la projection IKEv2. Le décodeur refuse doublons, page incomplète, identité absente ou ambiguïté PPP/SSTP ; aucune preuve de certificat ou admission n'en résulte. Build Release sans avertissement et deux bancs RRAS réussis sur le pilote : 56 nouveaux contrôles de fixtures, 52 contrôles sur doubles et 4 groupes. Aucune session RRAS native lue. [Contrat](../windows/server/Kermaria.Rras/CORRELATION.md), [bilan](../docs/SPRINT12_5_12_7_RESULTATS.md). **12.4 et 12.5–12.7 restent NO-GO fonctionnel.**

> **Sprint 12.6, pilote `9776578` :** cœur de cycle de vie SSTP et appels Rasapi32 compilés, avec admission publique toujours désactivée. La relance pilote Release réussit sans avertissement ; 76 tests sur fixtures et 19 essais natifs de lecture/refus passent. Aucun `RasDial`, `RasHangUp`, tunnel ou trafic SSTP n'a été exécuté. Autorité signée liée au PBK/EAP, exclusivité interprocessus, preuve native de session et récupération après crash manquent. [Cycle et limites](../windows/client/Kermaria.Sstp/LIFECYCLE.md), [bilan](../docs/SPRINT12_5_12_7_RESULTATS.md). **12.5–12.7 restent NO-GO produit ; 10E suspendue.**

> **Incréments `719588c` et `b2c80d1` intégrés :** SSTP dispose d'un lecteur Windows natif de routes IPv4 en lecture seule, borné et lié à un LUID/index fourni, sans lien attesté à une session ; 18 fixtures et 8 essais natifs passent sur le pilote. OpenVPN dispose d'un banc `test-backend` qui crée son faux enfant directement sous Job Windows ; 54 exécutions avec feature et 27 sans feature passent sur le pilote. Le résultat ne qualifie ni une connexion SSTP ni le lancement OpenVPN réel. [Bilan](../docs/SPRINT12_5_12_7_RESULTATS.md).

> **SSTP `2da1951` intégré :** un module client Windows interroge réellement `RasGetEntryPropertiesW` sur PBK explicite, vérifie les propriétés SSTP-only et conserve `LaunchEnabled=false`, `Connection=Unknown`. Au pilote : build Release, 17 fixtures et 8 essais Win32 de lecture/refus passent ; le PBK de test est vide, sans session SSTP. L'accès Hyper-V aux VM `KVP*` a été refusé par la stratégie RDC-07 et n'a pas été contourné. [Contrat et limites](../windows/client/Kermaria.Sstp/README.md).

> **Incréments intégrés au pilote `b5641fb` :** le prévol OpenVPN Windows `2505507` réserve fichiers, listener exclusif et Job Object en `LAB_ONLY`, mais `supervise` reste `Unsupported` ; tests Windows avec faux backend, aucun OpenVPN Community exécuté. L'adaptateur WireGuard Linux `b5641fb` configure réellement `wg` et le noyau dans trois namespaces neufs, avec clés en memfd, vérification de propriété et démontage. Au pilote : 51 tests unitaires et 7 intégration WSL, plus essai natif opt-in à deux handshakes, ICMP bidirectionnel et rollback/quarantaine vérifiés. Aucun de ces incréments n'ouvre l'admission produit. [Bilan](../docs/SPRINT12_5_12_7_RESULTATS.md).

> **Complément Sprint 12.7 — corrélation des plans intégrée à `c1de5ef` :** l’identifiant serveur .NET relie maintenant réponse HTTP, audit, requête interne et événement Rust. Le banc navigateur exige deux identifiants distincts et une correspondance exacte, sans ordre ni temps ; format borné et empreinte de rejeu historique conservés. [Contrat](../server/control-api/PROVIDER_PLAN_CONTRACT.md). Refus standard 503 et NO-GO activation inchangés.

> **Sprints 12.2–12.7, HEAD pilote examiné `c1de5ef` :** grants signés (`9a87855`, `9e379b1`) avec clé publique WireGuard, plan moteur `LAB_ONLY` (`936f3bd`, `1c2594b`), observations OpenVPN HOLD/`state` et refus `management-client-auth` (`6eeebe4`, `d2eb7f5`, `c554b66`), inventaires RRAS durcis (`b5ac69d`, `fba6624`, `c4f8220`) et observateur WireGuard Windows (`436b142`). Un registre local de clés WireGuard et un bail RAII `LAB_ONLY` (`ef09745`, `6a45e1e`) refusent les doublons, révisions périmées et supports Linux non qualifiés ; la fixture d'exécution épinglée est stabilisée (`5d7b6c4`). La demande API de plan avec cible explicite atteint le moteur Rust (`a15f7fd`, `2ba14bc`) ; le formulaire Web sélectionne une session et ses droits L3 et transmet la cible (`e9971f2`). Un banc E2E (`8d73c68`, `ff076c1`) exerce Chromium → Web → API → moteur Rust et session QUIC locale sans API simulée : deux refus 503, audit et teardown confirmés. WireGuard reste refusé sans ancre globale de production et preuve de possession. Always On (`2fd1562`, `495ecb5`) exige une autorité indépendante absente du service ; le banc HA (`a59f4ef`) refuse les supports Linux de verrouillage non qualifiés. Aucun collecteur OS exhaustif ni réservation atomique. Endpoint moteur/API 503, auto-connexion indisponible, sans `Connected` provider. `26cda8d` reste séparé et non intégré. [Bilan, essais et limites](../docs/SPRINT12_5_12_7_RESULTATS.md). **Chantiers inachevés, NO-GO produit.**

> **Reprise native du 5 novembre 2026 :** compte de la VM DEV WPF renouvelé ; checkpoint post rotation restauré et vérifié, ancien retiré. La suppression du secret résiduel reste soumise au contrôle d'exécution. Nouvelle PKI/politique, signature miniport sous Secure Boot et manifeste v2 sont les prérequis non satisfaits pour `--service-lab-pilot`. Aucun cycle WPF/QUIC/Web Admin n'a été produit. [Rapport](../docs/REPRISE_QUATRE_BLOCAGES_20261105.md). 10E suspendue.

> **Reprise après `8e3fa15` :** WPF intégré publié et lancé sur C2 avec manifestes et empreintes vérifiés ; l'ancien agent reste en quarantaine et le miniport est déconnecté. Le paquet agent corrigé est contrôlé mais non installé faute de preuve de libération du bail historique et de retour arrière actuel. PKI/politique expirées, QUIC/CRL arrêtés ; la procédure CA refusée n'a pas été reprise. [Rapport](../docs/REPRISE_C2_APRES_8E3FA15_20261105.md). **Cycle natif WPF/Web Admin NO-GO ; 10E suspendue.**

> **Reprise WPF native après `b12916a` :** C2 reste en quarantaine, le dernier essai n'a pas d'admission observée au relais. Le correctif de diagnostic `2a61770` et le retour `Disconnected` après nettoyage confirmé avant bail `7d54456` passent les tests locaux sur doubles. PKI/politique expirées, listeners QUIC/CRL absents et retour checkpoint non démontré ; aucune relance CA refusée. [Preuves et limites](../docs/REPRISE_NATIVE_WPF_WEB_20261105.md). **Cycle WPF/Web Admin non validé ; 10E suspendue.**

> **Reprise après `f7860b1` :** supervision Web des sessions et droits L3 effectifs livrée sous `dfff84a`, puis filtrage des certificats absents/révoqués et refus des réponses incohérentes sous `77b2151`. API et Web compilés, tests Web et HTTP API sur moteur simulé réussis. Les tests Rust de ce correctif attendent un environnement de build avec `dlltool.exe`. Aucun essai natif de route ou DNS ; PKI VPN valide et restauration QUAL démontrée manquent encore. **NO-GO natif 11.2 ; 10E suspendue.**

> **Mise à jour du 5 novembre 2026 :** banc route-only enrichi et vérification de signature de fixture exécutés localement ; vues Web Ports et Diagnostics câblées à l'instantané moteur, compilées et tests API réussis. La refonte WPF du worktree dédié est intégrée sous `b66ec63` et durcie sous `3d0d02b` ; build et tests client locaux réussis, vérification visuelle sur poste sans service actif. Prochain ordre : qualifier le nouveau WPF avec SCM et profil autorisé en laboratoire, puis obtenir une PKI VPN valide et un rollback QUAL démontré avant toute recette native IPv4 explicitement autorisée. **NO-GO natif 11.2 ; 10E suspendue.**

> **Nouvelle priorité du 4 novembre 2026 :** [sprints fonctionnels post-MVP](../docs/ROADMAP_FONCTIONNELLE_APRES_MVP_20261104.md). Le VPN L2/QUIC et WPF ont une preuve native LAB_ONLY ; **10E suspendue**. Les statuts historiques des lots ci-dessous sont conservés pour traçabilité.

> **Sprints 11.1 et 11.2, NO-GO produit :** 11.1 a livré demandes d'enrôlement, politique signée, API/Web, clé machine/CSR et tests loopback ; son parcours natif Web → WPF → QUAL/C2 reste à prouver. Le [Sprint 11.2](../docs/SPRINT_11_2_ETAT.md) ajoute droits L3 signés, lecture de session effective, transport machine mTLS et application Windows. Le sous-lot route-only passe les tests locaux, avec `dns=[]` et NRPT désactivé. **Priorité : GO natif IPv4 sur QUAL après point de retour vérifié**, politique valide et service/relai actualisés ; capturer route sur miniport, suppression exacte et baseline. Ensuite seulement trafic vers deuxième subnet et DNS autonome. 10E reste suspendue.

## Convention de priorité
- `P0` : vital pour le produit final, pas forcément livré dans le premier prototype.
- `P1` : important après fondations.
- Chaque lot possède des critères vérifiables et une dépendance explicite. Paralléliser seulement les lots sans conflit sur les mêmes fichiers.

## Lot A — Monorepo, contrats et qualité (démarrer immédiatement)
**But** : base projet propre, reproductible, tests automatiques. **Dépendance : aucune.**
- A01 — Créer workspace Rust et crates `kvp-protocol`, `kvp-switch`, `kvp-core`, `kvp-lab`, `kvp-transport-quic`; démarrer chaque projet compilable.
- A02 — CI multi-OS Rust (fmt/clippy/test), scripts Windows PowerShell et Unix, lint, rustfmt, dépendances versionnées.
- A03 — Schémas versionnés des objets hub/port/session/adaptateur/politique ; erreurs et logs structurés.
- A04 — Documenter compilation Windows Server/Windows 11, build dans Windows avec WinUI 3/WDK, contraintes de signatures.
**Done** : dépôt compilable, tests automatisés au vert, aucune dépendance à un service production.

## Lot B — Moteur L2 en mémoire (démarrer en parallèle après contrats A03)
- B01 — Parser/encoder Ethernet II + 802.1Q strict (contrôle trame 64..1518+tags selon politique), fuzz.
- B02 — FDB MAC par hub/VLAN, apprentissage, aging, flapping, bornes et compteurs.
- B03 — Ports virtuels client/bridge/router/cascade simulés ; forwarding unicast, unknown, broadcast et multicast.
- B04 — Isolation hubs, VLAN access/trunk allowlist, règles ACL et filtrage anti-DHCP/RA optionnel.
- B05 — Storm control, limites et audit, mécanisme d'interdiction des boucles en test.
- B06 — CLI lab `hub create`, `port add`, `send`, `show fdb`, `show stats` et scénario d'échange ARP/ping simulé.
**Done** : plusieurs hubs L2, forwarding correct démontré par tests automatiques sans carte Windows réelle.

## Lot C — Transport chiffré + protocole Kermaria (après A03, parallèle B)
- C01 — ADR QUIC/TLS1.3, identité client/serveur via certificats et negotiation de protocole versionnée.
- C02 — Format datagramme, fragmentation/réassemblage bornés, MTU, anti-DoS, timeouts et métriques.
- C03 — Sessions : authentification, binding hub côté serveur, heartbeats, reconnexion et erreurs typées.
- C04 — Deux processus de test échangent des trames via boucle locale ou réseau virtuel isolé.
- C05 — Tests malformation/downgrade/certificats invalides/perte réseau/retransmissions si nécessaires.
**Done** : transport chiffré bidirectionnel de trames entre deux instances de labo ; pas de claim production.

## Lot D — Pilote et adaptateurs Windows (étude D0 immédiate ; implémentation après preuves)
- D00 — Matrice WDK / Windows 11 / Windows Server 2025 / HVCI ; ADR NDIS vs NetAdapterCx ; licences et signatures.
- D01 — Projet de pilote Ethernet virtuel (NDIS miniport ou NetAdapterCx choisi après D00) avec file `tx/rx` ; compile si WDK présent.
- D02 — Provisionnement d'instances multiples : GUID, MAC stable/unique, visibilité `Get-NetAdapter` sur VM laboratoire.
- D03 — IPC sécurisé agent↔pilote, shutdown, redémarrage, reprise et non-perturbation des NIC physiques.
- D04 — packaging test signé/production signed readiness + réinstallation/désinstallation propre.
**Done D00** : rapport de faisabilité vérifiable. **Done D02** : plusieurs NIC créées réellement sur VM de labo, pas de production.

## Lot E — Serveur Windows et bridges VLAN (après B, C, D03 pour vrai trafic)
- E01 — Service Windows Rust lifecycle, installation/désinstallation en lab, événements Windows et health.
- E02 — `BridgeProvider` Windows et inventaire des NIC GUID, VLAN access/trunk, configuration en read-only.
- E03 — Protocole d'activation de bridge lié à autorisation, backoff et rollback ; **sur VLAN test uniquement**.
- E04 — Injection/réception trames entre switch virtuel et vNIC Hyper-V ; logs et tests ARP/DHCP IPv4.
- E05 — L3 routeur virtuel + accès à un hub L2 via interface routeur, tests routes/ACL.
**Done** : bridge L2 fonctionnel dans VLAN de labo isolé. Aucune commande en production.

## Lot F — Control API et Web (dès schémas A03, parallèle B/C)
- F01 — ASP.NET Core Web API v1 + auth test, OpenAPI et backend simulé ; évènements SSE/WebSocket éventuels.
- F02 — RBAC complet avec tests deny-by-default ; append-only journal/audit.
- F03 — React dashboard, connexions/profils, hubs, appareils, logs, paramètres, cluster ; reproduire l'identité validée.
- F04 — Gestion de configuration versionnée, modèle de réplication et source de vérité ; pas de gestion de secret en clair.
- F05 — Mauvais état serveur/API -> UI fiable, permission locale/web harmonisée.
**Done** : interface opérationnelle sur backend de test clairement signalé ; tests RBAC intégration.

## Lot G — Client Windows et agent (après A03 ; UI parallèle moteur)
- G01 — Agent Rust exécuté en service Windows (dev VM), profil machine et utilisateur séparés.
- G02 — IPC local sécurisé, liste des interfaces/profils ; simulateur de données tant que D pas disponible.
- G03 — Interface C#/WinUI 3 sur maquettes, accessibilité, tray, statuts et notifications.
- G04 — connexion/déconnexion, résolution DNS et routes en labo, aucun effet sur profils SoftEther.
- G05 — Always On, challenge serveur de confiance, priorités VPN/Tailscale, backoff, journalisation.
**Done** : flux UI réel dans labo, aucun faux état « Connecté » en absence de moteur.

## Lot H — Haute disponibilité et migration (après E/F/G ; design ADR tôt)
- H00 — ADR de quorum/témoin, fencing, propriété unique des ponts L2, politiques de partition.
- H01 — Deux serveurs lab répliquent les configs sans fuite secrets ; évolution versionnée.
- H02 — un seul bridge par hub/VLAN, basculement vers nœud secours avec changement IP permis.
- H03 — découverte des endpoints, reconnexion client, mise à jour routes/DNS et diagnostics.
- H04 — inventaire lecture seule SoftEther + ports et NAT ; scénario de migration/rollback signé.
**Done** : panne d'un serveur ou partition simulée sans double bridge, restauration de la connectivité.

## Lot I — IKEv2 et autres protocoles standards (étude tôt ; implémentation après socle)
- I00 — Étudier RFC 7296/ESP/NAT-T, auth cert/EAP, possibilités et restrictions Windows, licences et chemin autonome.
- I01 — Découpler le module d'accès IKEv2 L3 du switch L2 (adaptateur routeur virtuel et ACL).
- I02 — Fournir une implémentation interopérable avec VPN natif Windows, prouvée par tests et capture protocolaire.
- I03 — Étudier OpenVPN et L2TP selon appareils cibles, licences et conflits de ports.
**Done I02** : IKEv2 réel, certs, DNS, routage, retours bidirectionnels, NAT-T, tests mauvais secrets/cert et failover documenté. Sinon statut « non pris en charge ».

## Ordonnancement conseillé
- Première passe Codex : A + B + C + D00 + F01/F03 avec backend **explicitement simulé**.
- Deuxième passe : D01-D03 sur VM lab Windows + G01-G04.
- Troisième passe : E sur VLAN strictement isolé, F complet, tests de sécurité.
- Quatrième passe : H et I, essais de charge et tests de migration, validation indépendante avant toute prod.

## Lot J — Généralisation et distribution du produit (directive du 31 octobre 2026)
**But** : faire de Kermaria VPN un produit autonome, multi-organisations et distribuable, sans lier le code à HOME.BZH. Ce lot n'interrompt pas A–D00 ; voir `docs/PRODUCT_STRATEGY.md`.
- J00 — **Dès A–C** : contrats versionnés avec organisation explicite ; refus des croisements organisation/hub/session dans les tests ; aucune constante d'entreprise dans les binaires ou valeurs actives par défaut.
- J01 — **Après F/G** : assistant de première installation auto-hébergée, configuration initiale validée, identité administrateur et certificats ; fonctionnement sans AD/UniFi/Hyper-V/cloud ; tests d'installation sur environnement vierge.
- J02 — **Avec F/G** : ressources UI français/anglais, erreurs localisées hors protocole, accessibilité et tests de bascule de langue.
- J03 — **Après D/E/G** : installateurs et désinstallation Windows, migrations de configuration réversibles, mises à jour signées, compatibilité client/serveur publiée, signature et qualification du pilote par cible.
- J04 — **À chaque livraison** : inventaire des dépendances directes/transitives et licences, notices, SBOM et revue juridique avant distribution ; politique de maintenance et traitement des vulnérabilités.
- J05 — **Avant commercialisation** : tests de sécurité multi-organisations sur API, stockage, transport, hubs, journaux et sauvegardes ; validation indépendante et documentation d'exploitation générique.

**Done J00** : les tests refusent explicitement une association d'une autre organisation et les contrats v1 restent lisibles ou refusés de façon documentée. **Done J01–J05** : preuves sur installation vierge, campagnes de sécurité et artefacts signés ; un prototype `LAB_ONLY` ne satisfait pas ces critères.

## Suivi de la deuxième phase — 31 octobre 2026

- **Service de laboratoire E00/C03 : partiellement réalisé et testé.** Un serveur QUIC associe certificat/organisation/hub/port/MAC selon une politique signée ; deux clients multiprocessus échangent des trames sur loopback. Restent PKI, expiration/anti-rejeu des politiques, admission parallèle, fournisseur de ports Ethernet Windows et observabilité durable.
- **Routeur E05 : prototype IPv4 en mémoire testé.** LPM, ACL, TTL/checksum et MTU fonctionnent en simulation isolée ; ARP, port routeur continu, ICMP d'erreur et IPv6 restent à développer.
- **D01 : prototype incomplet.** File mémoire C compilée/testée ; squelette NDIS non compilé et incapable de démarrer une carte. D02/D03 et tunnel inter-VM restent bloqués par la chaîne WDK, le développement du miniport, la signature et l'autorisation d'installation en VM.
- **F01/F03 : backend et UI de laboratoire testés.** API locale authentifiée et auditée, contrat OpenAPI v1, console React fr/en avec hubs explicitement simulés. La liaison au moteur, les permissions produit et le multi-tenant de bout en bout manquent.
- **C02/C05 : étude documentée, non validée.** Comparaison flux QUIC/DATAGRAM, MTU et plan de mesure des pertes dans `docs/ADR-006-QUIC-FLUX-DATAGRAMMES.md` ; aucun résultat de perte inter-VM ou fragmentation applicative.
- **Critère ARP/ping réel entre deux VM : NON EXÉCUTÉ.** Ne pas déduire ce résultat des trames construites par tests. Voir `docs/ETAT_IMPLEMENTATION.md` et `docs/PREUVES_PHASE2.md`.

## Suivi de la troisième phase — 31 octobre 2026

- **Critère Linux L2 atteint en LAB_ONLY** : deux VM QEMU Alpine indépendantes, deux TAP internes aux invités, ARP et ping IPv4 3/3 dans les deux sens à travers le service QUIC Kermaria ; PCAP TAP/contrôle, tables de voisins, refus inter-organisation et topologie isolée dans `lab/evidence/phase3-qemu-two-vms/`. Ce résultat ne valide pas Windows.
- **C02/C05 toujours ouverts** : keepalive QUIC testé après 35 s d'inactivité, mais aucun test de perte induite 1/5 %, PMTU, fragmentation ou comparaison DATAGRAM.
- **D01/D02 toujours ouverts sur Windows** : script WDK reproductible et échec explicite en l'absence de MSVC/WDK ; aucun SYS/INF/CAT, pilote compilé ou NIC Windows. L'installation en VM exige l'autorisation préalable de l'utilisateur.
- **F lecture moteur partielle** : statut interne authentifié/filtré par organisation, API qui refuse les réponses invalides et console qui distingue hubs observés/fictifs ; contrôle central de configuration et RBAC produit restent ouverts.
- **E05 routage partiel** : cache de voisins IPv4 testé, mais pas de sollicitation/validation ARP, ICMP d'erreur, injection depuis le serveur ou IPv6 effectif. L'ARP démontré par les VM est L2 natif des invités.
- **Sécurité politique v2 partielle** : module signé avec expiration/révision/révocation/quotas testé seul ; schéma incomplet pour le serveur, magasin anti-rejeu volatile. Priorité suivante : convergence du contrat et intégration durable, puis test de fermeture des sessions sur expiration/révocation.

## Suivi de la quatrième phase — 31 octobre 2026

- **Sécurité v2 Linux LAB_ONLY : intégrée et testée.** Admission mTLS liée au document Ed25519 v2, à l'organisation, au hub, au port, au VLAN, à la MAC et aux ACL ; fermeture des sessions à la révocation, au changement de politique et à expiration ; journal de révisions local synchronisé/verrouillé sous Unix, refus du rejeu après redémarrage. Restent protection contre restauration/suppression privilégiée du journal, rotation de clés, horloge fiable et portage Windows.
- **Linux L2 : revalidé après intégration.** Deux QEMU Alpine distinctes, ARP/ICMP 3/3 dans les deux sens, PCAP TAP/QUIC, refus inter-organisation, refus des chemins de contrôle directs et arrêt vérifié dans `lab/evidence/phase4-qemu-final-full/`. Le service utilise toujours QUIC Streams. L3 intégré au service, bridge physique, HA et production restent ouverts.
- **Transport : prototype DATAGRAM distinct et bancs LAB_ONLY.** `KVD1` versionné avec fragmentation/réassemblage bornés ; tests et mesures loopback/netem 0/1/5 %, réordonnancement configuré, MTU loopback réduit, saturation et reconnexion explicite. Aucun DATAGRAM dans serveur/TAP ni choix de transport sur la base de ces mesures ; PMTU, réordonnancement réel et comparaisons inter-VM restent à prouver.
- **Windows D01–D03 : préparation seulement.** Modèles de deux adaptateurs et IPC utilisateur testés, file noyau expérimentale non reliée testée avec stubs. Absence de MSVC/WDK : aucun SYS/INF/CAT, compilation WDK, installation ou carte Windows. Les callbacks NDIS et le paquet compilable restent P0 ; installation sur VM isolée uniquement après autorisation explicite et retour arrière.
- **F lecture moteur : étendue.** API et console exposent hubs, ports, sessions et comptes issus d'un instantané moteur filtré, avec refus des réponses inter-organisations/incohérentes et rôles locaux. Les premières **mutations réelles** et la source de vérité de configuration sont encore non développées ; les créations de hubs existantes restent simulées et auditées.
- **Qualité et commercialisation : ouvertes.** 52 tests Rust de workspace réussis sur WSL après intégration, 2 bancs lancés séparément ; .NET, Web et C testés. Pas de CI distante ni qualification Windows Server 2025. Les exigences J01–J05, inventaire/licences/PKI/installation et validation indépendante restent à traiter avant toute revendication commercialisable.

## Suivi de la cinquième phase — 31 octobre 2026

- **P0 Windows D01–D04 toujours bloqués.** L'hôte RDC-07 n'a ni MSVC ni WDK ; le média EWDK 26100.6584 est soumis à l'acceptation des conditions Microsoft et aucune VM Windows de construction isolée n'est disponible. Guide et script de vérification préparés, tests C avec faux NDIS réussis, mais miniport non initialisable, aucun build WDK, SYS/INF/CAT validé, signature ou adaptateur. Prochain jalon : média licencié et VM isolée, puis compilation réelle et correction des diagnostics. Installation de pilote seulement après autorisation explicite et retour arrière.
- **F contrôle réel amorcé.** Console → API → moteur Linux crée un hub L2 vide, confirmé et reconstruit après redémarrage ; jeton de commande distinct, organisation/role vérifiés, journal et idempotence. La [preuve intégrée](../lab/evidence/phase5-admin-integrated/README.md) couvre 201/200/409/403. Restent suppression et promotion de hub, ports, ACL, déconnexion, compteurs de trafic, stockage Windows et réplication. Les hubs administratifs ne peuvent pas entrer en collision avec une révision signée ; test de correction à même révision.
- **E05 L3 IPv4 réalisé en LAB_ONLY sur deux VM.** Interfaces et ACL signées, ARP des passerelles, MAC de routeur et TTL 63 dans les PCAP ; ping OS 3/3 dans les deux sens dans [la preuve intégrée](../lab/evidence/phase5-integrated-l3/README.md). L2 conservé 3/3 dans [sa propre campagne](../lab/evidence/phase5-integrated-l2/README.md). IPv6, fragmentation sortante, routage indirect et production restent ouverts.
- **C02/C05 comparaison inter-VM étendue.** TCP/UDP/ICMP, pertes 0/1/5 %, MTU 1280, RTT et ressources mesurés dans [le banc](../lab/evidence/phase5-transport-two-vm-validated/README.md). DATAGRAM/TCP au MTU réduit échoue de façon reproductible ; [PCAP](../lab/evidence/phase5-transport-mtu1280-retest/README.md) montrent des UDP avec DF trop grands et des ICMP MTU 1280. Streams demeure opérationnel. Diagnostiquer puis répéter avant tout choix ou intégration DATAGRAM au serveur.
- **Politique v2 durcie sous Unix.** Journal HMAC-SHA256 chaîné avec secret séparé, rotation manuelle du signataire testée, validation fabric/routeur et hubs administratifs avant commit. Une restauration complète par administrateur privilégié reste hors du modèle de protection local ; prévoir ancrage externe si le risque l'exige.
- **Qualité intégrée.** 63 tests Rust réussis, 2 bancs ignorés par défaut ; Clippy 1.93 `-D warnings`, format Rust 1.88, compilation Linux Rust 1.88, tests .NET, 5 tests Web, build frontend et tests C ASan/UBSan réussis. Aucun test WDK, Windows Server 2025 ou CI distante ne peut être revendiqué.

## Suivi de la sixième phase — 31 octobre 2026

- **D01–D04 Windows : BLOQUÉ externe.** Média EWDK 26100.6584 non fourni/accepté, aucune VM Windows de construction isolée ni MSVC/WDK local. Les dix bancs C avec faux NDIS passent ; RX/filtrage/pause expérimentaux mais initialisation toujours fermée. Course de complétion de pause, OID/datapath/IPC noyau et INF/CAT/SYS validés restent ouverts. Ne pas installer de pilote sur RDC-07 ou une VM sans autorisation explicite et retour arrière.
- **C02/C05 DATAGRAM : défaut caractérisé, contournement borné.** [Diagnostic](../lab/evidence/phase6-datagram-diagnostic/README.md) : estimation Quinn périmée après baisse MTU à chaud, détection de trou noir trop tardive pour TCP. `KVP_LAB_PATH_MTU=1280` opt-in avant connexion du banc LAB_ONLY borne la charge UDP ; essais indépendants 2 Mio TCP réussis à 1280 initial, 1500→1280 déclaré et pertes 1/5 % sur sessions neuves. Une baisse sous la borne reste non récupérée ; aucune bascule du serveur Streams.
- **F contrôle : création et suppression réelles bornées.** [Preuve Web](../lab/evidence/phase6-admin-suppression/README.md) de suppression d'un hub administratif vide après création, deux redémarrages, refus hub signé/non vide et auditeur ; journal v1 compatible/idempotent. Ports/ACL signés, déconnexion avec génération de session et compteurs réels restent P1 avec contrats et tests à définir avant activation.
- **G client Windows : prototype lecture seule.** WPF FR/EN compilé/testé, captures d'état « agent indisponible », IPC CurrentUserOnly de seule consultation, inventaire, modèle de backoff et observateur réseau à transitions simulées. Service SCM, authentification d'application, UI complète de la maquette, découverte signée et connexion VPN restent non développés. [ADR HA](../docs/ADR-010-HA-FENCING.md) et [étude IKEv2](../docs/ADR-011-IKEV2-ETUDE.md) ne prouvent aucune fonctionnalité HA/IKEv2.
- **Non-régression moteur sur sources intégrées.** Deux VM QEMU L2 et L3 : ARP, QUIC et ping 3/3 dans les deux sens, isolation et nettoyage dans [L2](../lab/evidence/phase6-integrated-l2/README.md) et [L3](../lab/evidence/phase6-integrated-l3/README.md). 66 tests Rust, Clippy strict, Rust Linux 1.88, tests .NET/Web et bancs C passent ; aucun WDK/Windows Server 2025 ou CI distante revendiqué.

## Suivi de la huitième phase — 31 octobre 2026

- **D01–D04 : blocage externe inchangé.** Recherche ciblée sur RDC-07 : aucun `cl.exe`, `msbuild.exe`, `inf2cat.exe`, média EWDK officiel ou VM Windows de construction isolée identifiée. Aucune nouvelle simulation WDK, compilation réelle, SYS/INF/CAT ou installation. Dès fourniture du média accepté et d’une VM isolée, exécuter la [procédure EWDK](../windows/driver/EWDK-VM-LAB.md), corriger les diagnostics puis demander une autorisation distincte et un retour arrière avant toute installation.
- **G01/G02 : service Windows préparé, SCM non validé.** Projet `Kermaria.Agent` compilé en .NET 10, entrée SCM `LAB_ONLY`, script d’installation/désinstallation gardé par UUID de VM et refus RDC-07, IPC lecture seule versionné avec DACL explicite et contrôle du SID LocalSystem côté WPF. Tests d’état/erreur, requêtes invalides et deux cycles **réels de processus distincts** avec lecture et arrêt propre ; [preuves](../lab/evidence/phase8-integrated/README.md). Aucun service installé/exécuté sous SCM, aucune ACL multi-comptes ni reprise après panne prouvée ; interfaces/routes/DNS intacts.
- **F04/F05 : politique signée renforcée, migration en contrat.** ACL dupliquées, inter-VLAN, inter-organisations ou pointant vers un port absent refusées par le validateur ; test processus de correction à **même révision** après refus et reprise au redémarrage. Le [contrat de migration hub administratif→politique signée](../docs/CONTRAT_MIGRATION_HUB_SIGNE.md) fixe intention, empreintes, journaux, idempotence et reprise après crash, mais la transaction et la mutation Web des ports/ACL ne sont pas développées. [Clics navigateur LAB_ONLY](../lab/evidence/phase8-admin-web/README.md) : création admin 201 vérifiée dans le moteur, auditeur 403 et aucune création ; [trace](../lab/evidence/phase8-admin-web-trace/README.md) d’une requête auditeur annulée après 403 via Vite, cause interne inconnue.
- **H00/H01 : prototype HA simulé.** `kvp-ha-lab` dans le workspace : deux nœuds, témoin logique, quorum et point d’accès qui refuse une ancienne époque après fencing ; six scénarios déterministes et [un banc à quatre processus](../lab/evidence/phase8-ha-multiprocess/README.md) vérifient panne, partition orchestrée, bascule et redémarrage ancien propriétaire. Aucun bridge physique, VLAN, trafic Ethernet, consensus distribué, terme durable ou fencing d’infrastructure ; **aucune HA réelle revendiquée**.
- **C02/C05 : gel DATAGRAM.** Le serveur conserve QUIC Streams. Les échecs PMTU 1500→1280 de phase 7 restent bloquants ; aucun changement de protocole ou test existant supprimé. Feedback/sondes versionnés, quotas, essais inter-VM et preuve du chemin complet requis avant une réévaluation.
- **Validation intégrée.** [77 tests Rust réussis, 2 bancs ignorés](../lab/evidence/phase8-integrated/README.md), Clippy strict, formatage, builds et tests .NET, 7 tests Web/build, 12 bancs C avec faux NDIS réussis. L2 et L3 Streams revalidés sous trois namespaces WSL : ARP, QUIC et ping OS **2/2 dans chaque sens**, TTL 63 pour L3, refus inter-organisation et nettoyage. Les preuves à deux VM des phases précédentes sont conservées ; aucune nouvelle VM Alpine, Windows Server 2025, installation autonome, HA matérielle ou IKEv2 interopérable validée. L2 natif par défaut, L3 intégré, hubs isolés, bridges explicites et propriété unique, isolation multi-organisations et commercialisation internationale restent des exigences non levées par le prototype.

## Suivi de la septième phase — 31 octobre 2026

- **D01–D04 : préparation, blocage EWDK inchangé.** Le modèle de pause réserve une seule complétion sous concurrence et les files expérimentales ferment/purgent sous verrou ; tests ciblés GCC avec ASan/UBSan et analyse `-fanalyzer`, contrats TX/RX/annulation/destruction et procédure de build [EWDK](../windows/driver/EWDK-VM-LAB.md) documentés. Le vrai miniport reste non initialisable : aucun callback NDIS qualifié, WDK compilé, SYS/INF/CAT validé ou pilote installé. Prochain jalon externe : média officiel et VM Windows isolée ; compiler et corriger les diagnostics, sans installation avant autorisation explicite et plan de retour arrière.
- **C02/C05 : variation de PMTU partiellement traitée, DATAGRAM toujours bloqué.** La taille Quinn est relue pour chaque fragment et un `TooLarge` concurrent provoque une reprise bornée du fragment courant ; les quotas et expirations de réassemblage sont testés. [Campagnes 1500→1280 avec TCP actif, pertes 0/1/5 % et PCAP](../lab/evidence/phase7-datagram-local/README.md) dans deux namespaces isolés : certains transferts aboutissent, d'autres expirent, y compris à 0 %. La récupération varie avec la détection du trou noir ; aucune preuve de robustesse ni essai à deux VM. Définir un feedback/sondage versionné et borné, le valider sous perte et dans le service complet avant toute activation DATAGRAM.
- **F : administration réelle étendue.** [Déconnexion Web HTTP → API .NET → moteur QUIC](../lab/evidence/phase7-admin-disconnect/README.md) ciblée par génération, avec journal durable/idempotent, fermeture, reconnexion protégée, rejeu 200, ordre périmé 409 et auditeur 403. Les compteurs par hub exposent trames/octets du switch et ses rejets ; ils sont volatils et n'incluent pas toutes les erreurs réseau. Les ports et ACL ne sont toujours modifiables que par une politique Ed25519 v2 complète, signée et à révision monotone ; procédure dans [ADR-009](../docs/ADR-009-CONTROLE-ADMIN-LAB.md), aucune commande Web de contournement.
- **G : client WPF LAB_ONLY avancé.** Navigation, profils utilisateur locaux validés, écran d'administration informatif, états/erreurs, tray et notification sur perte d'agent ; accueil rapproché de la maquette sans connexion fictive, [capture et limites](../windows/client/README.md). Build Release et tests .NET réussis. Le tray/notifications ne sont pas vérifiés visuellement ; SCM, IPC privilégié, connexion/failover, routes et DNS restent non développés. [ADR-012](../docs/ADR-012-CLIENT-WINDOWS.md) fixe le choix WPF provisoire et les droits futurs communs au Web.
- **Validation intégrée et limites.** [69 tests Rust, 2 bancs ignorés](../lab/evidence/phase7-integrated/README.md), Clippy strict, formatage, .NET et Web réussis ; L2 Streams revalidé dans trois namespaces Linux (ARP et ping 2/2 dans chaque sens). ISO Alpine vérifiée indisponible : pas de nouvelle campagne à deux VM ni de ping OS L3 ; tests Rust L3 multiprocessus réussis. Aucun WDK, Windows Server 2025, bridge physique, HA ou IKEv2 fonctionnel n'est revendiqué. L2 natif par défaut, L3 intégré, hubs isolés, bridges configurables avec propriété unique et cible produit multi-organisations restent les contraintes d'architecture.
