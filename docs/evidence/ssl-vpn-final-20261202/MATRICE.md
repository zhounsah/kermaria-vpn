# SSL-VPN — matrice de recette et incident P0

Révision du 2 décembre 2026 ; aucune lecture ni mutation VM lors de cette révision. Cette version remplace le découpage précédent en 24 lignes, qui était limité à P0 et n'utilisait pas les groupes officiels. Les identifiants de l'ancienne matrice ne doivent pas être comparés aux nouveaux : le dénominateur et les groupes ont changé.

## Portée, sources et méthode

Les groupes demandés par le propriétaire sont **SSL-01 client/L2**, **SSL-02 L3/transport**, **SSL-03 identité/sécurité** et **SSL-04 maintenance**. L'inventaire décompose les critères et refus du mandat transmis, des [exigences](../../context/REQUIREMENTS.md), des [critères de recette](../../context/ACCEPTANCE_TESTS.md), du [plan de conformité](../../context/CONFORMANCE_PLAN.md), de la [réorientation TLS](../../REORIENTATION_SSL_TLS_20261114.md) et du [suivi V1](../../SUIVI_MISSION_V1.md). Le texte intégral d'un éventuel mandat SSL distinct n'a pas été retrouvé dans les sources consultées : l'exhaustivité est donc fondée sur ces documents et les instructions reçues, et reste à compléter si ce mandat contient d'autres cas.

**Unité et règles.** Une ligne représente un comportement attendu ou un refus distinct, jamais une étape opérateur comptée comme fonctionnalité. Un même essai peut étayer plusieurs critères distincts : ces lignes ne sont pas des essais indépendants. `PASS` exige la preuve de la ligne entière dans le périmètre et sur la version indiqués. `PARTIAL` indique une preuve incomplète, y compris un statut seul ; `FAIL` une contradiction observée ; `BLOCKED` une précondition explicitement bloquante ; `NOT RUN` une absence de recette pertinente dans les preuves consultées. `?` signifie version, date, commit et preuve historique inconnus pour cette ligne, pas absence certaine de tout test ailleurs. Le statut candidat `NOT RUN` n'affirme pas que la fonctionnalité est absente.

**Historique H.** Sauf précision dans la référence ci-dessous, les constats H concernent le client Windows P0 **1.0.16** du commit `9891957e`, le serveur **1.0.54** du commit `ff8cfacc`, le **2 décembre 2026** et les seules révisions de droits r3, r4 ou r5 indiquées. Ils ne représentent pas l'état courant. `SessionStatus` L2 y est `Unverified` : `Connected`, un listener ou un processus `Running` seuls ne suffisent jamais à compter un VPN fonctionnel.

**Candidat C.** Les MSI LAB client 1.0.19 et serveur 1.0.55 sont issus de `e5530226d9f545b17cd8837a5fdb824de7d6b2b8`, SHA-256 respectifs `6FD6DCA4F7CE8070BF356C3CF0BAED71647F243C75B364ED7F60679F4E4310D9` et `FD83C1D23A13CD7710E951657C84BBD0103B23BEF3FBC9B356EBC3BC0014B9E8`. Le client inclut les correctifs de reconnexion, DHCP et arrêt administré ; le serveur inclut les correctifs broker et L3. Le serveur a été mis à niveau sur P0 le 3 décembre, avec politique observée inchangée ; [preuve native et limites](UPGRADE-SERVER-155.md). Le client n'est pas installé et le trafic après mise à niveau reste non testé. Les intrants IPsec du serveur proviennent d'une branche non intégrée et non qualifiée. Aucun PASS natif du candidat n'est déduit des tests sur fixtures. `BLOCKED` désigne ici les scénarios prévus sur le client P0 tant que le clone sain reste isolé et que son identité n'est pas généralisée ; les autres scénarios non exercés restent `NOT RUN`. La VM cliente incidente est préservée. Les sources sont un état au moment de la rédaction, pas une vérification d'état ultérieur.

**Références H :**

- `R3-TRAFFIC` : client 1.0.16 / serveur 1.0.54, r3, 02/12/2026, [trafic, DHCP et DNS](../ssl-vpn-p0-msi-transaction-20261202/traffic-l2.json) et [recette](../ssl-vpn-p0-msi-transaction-20261202/RECETTE.md).
- `R3-BRIDGE` : mêmes versions, r3, 02/12/2026, [état du pont](../ssl-vpn-p0-msi-transaction-20261202/bridge-l2-1.0.54-apres-trafic.json) et [recette](../ssl-vpn-p0-msi-transaction-20261202/RECETTE.md). Un pont ouvert ne prouve pas les trames 802.1Q sur carte physique.
- `R3-RECETTE` et `ROTATION` : mêmes versions, r3, 02/12/2026, [recette](../ssl-vpn-p0-msi-transaction-20261202/RECETTE.md), [rotation](../ssl-vpn-p0-msi-transaction-20261202/password-p0-rotate.json), [ancienne tentative](../ssl-vpn-p0-msi-transaction-20261202/client-password-original-refused.json) et [nouvelle tentative](../ssl-vpn-p0-msi-transaction-20261202/client-password-rotated-connected.json).
- `R5-IMPORT`, `R5-CONNECT`, `R5-TCP`, `R5-RIGHTS` : mêmes versions, r5, 02/12/2026, [import](../ssl-vpn-final-client-20261202/client-import-r5.json), [connexion](../ssl-vpn-final-client-20261202/client-service-connect.json), [bail et ICMP](../ssl-vpn-final-client-20261202/client-tap-connected-r5.json), [TCP source TAP](../ssl-vpn-final-client-20261202/client-tap-traffic-r5.json), [droits observés](p0-test-access-restored.json).
- `OFF`, `UI`, `CUT`, `CUT-MANUAL` : client 1.0.16, 02/12/2026, [OFF r3](../ssl-vpn-p0-msi-transaction-20261202/network-after-ui-off.json), [parcours UI](../ssl-vpn-p0-msi-transaction-20261202/RECETTE.md), [interface connectée](../ssl-vpn-p0-msi-transaction-20261202/client-mode-simple-connecte-1.0.16.png), [coupure de transport](p0-transport-cut.json), [état après](p0-after-transport-cut.json), [transport rétabli](p0-transport-restored.json) et [commande manuelle](p0-reconnect-manual.json).
- `REVOCATION`, `REVOKED` : client 1.0.16 / serveur 1.0.54, r4, 02/12/2026, [transition](../ssl-vpn-p0-msi-transaction-20261202/p0-revocation-native-state.json), [réseau client](../ssl-vpn-p0-msi-transaction-20261202/client-network-after-revocation.json), [serveur après redémarrage](../ssl-vpn-p0-msi-transaction-20261202/p0-after-revocation-restart.json) et [refus](../ssl-vpn-p0-msi-transaction-20261202/client-password-revoked-after-reboot.json). La catégorie client historique ne suffit pas à elle seule à distinguer TLS et autorisation.
- `MSI-FRESH`, `MSI-UPGRADE`, `MSI-CLIENT`, `MSI-RECEIPT` : 02/12/2026, [installation serveur 1.0.54](../ssl-vpn-p0-msi-transaction-20261202/fresh-install-1.0.54.json), [mise à niveau serveur](../ssl-vpn-p0-msi-transaction-20261202/upgrade-Server-1.0.54.json) suivie du [trafic P0](../ssl-vpn-p0-msi-transaction-20261202/traffic-l2.json), [client 1.0.16](../ssl-vpn-p0-msi-transaction-20261202/upgrade-Client-1.0.16.json), [continuité du reçu](../ssl-vpn-p0-msi-transaction-20261202/RECETTE.md). L'installation vierge relève un service arrêté et ne démontre pas à elle seule un parcours opérationnel complet.
- `RADSEC` : fixture TLS 1.3 en boucle locale le 02/12/2026, commit exact et fournisseur réel non attestés dans le [suivi](SUIVI.md) ; ce n'est pas une authentification RADIUS native de bout en bout.
- `INCIDENT` : tentative temporaire de composant `dad24c3c`, 02/12/2026, [état et refus](../ssl-vpn-final-client-20261202/password-reconnect-rollback-refused.json). Elle ne qualifie ni MSI ni candidat combiné.

## Dénominateur et résultats

| Groupe officiel | Total | H PASS | H FAIL | H PARTIAL | H BLOCKED | H NOT RUN | C PASS | C FAIL | C PARTIAL | C BLOCKED | C NOT RUN |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| SSL-01 | 55 | 4 | 5 | 8 | 0 | 38 | 0 | 0 | 0 | 48 | 7 |
| SSL-02 | 53 | 1 | 3 | 3 | 1 | 45 | 0 | 0 | 0 | 10 | 43 |
| SSL-03 | 59 | 1 | 0 | 10 | 0 | 48 | 0 | 0 | 0 | 10 | 49 |
| SSL-04 | 45 | 1 | 1 | 8 | 0 | 35 | 0 | 0 | 1 | 0 | 44 |
| **Total** | **212** | **7** | **9** | **29** | **1** | **166** | **0** | **0** | **1** | **68** | **143** |

**PASS historique : 7/212 ; PASS candidat : 0/212.** Les diagnostics, relevés partiels et tests de composants ne constituent pas des lignes PASS supplémentaires. Un dénominateur aussi large n’est pas une estimation de délai ni un GO production.

## SSL-01 — client et L2

| ID | Critère ou refus | Référence mandat | Historique H | Preuve H | Candidat C |
|---|---|---|---|---|---|
| SSL-01-001 | Installer le client Windows 11 vierge sans objet métier ni connexion automatique | OPS-01, UX-02 | NOT RUN | ? | BLOCKED |
| SSL-01-002 | Installation du service moteur uniquement sur action administrateur | MAN-01, AGENTS | NOT RUN | ? | BLOCKED |
| SSL-01-003 | Importer un profil L2 avec revue de son identité et de sa confiance | AUTH-01 | PARTIAL | R5-IMPORT | BLOCKED |
| SSL-01-004 | Connecter un client neuf Password de bout en bout avec trafic L2 | AUTH-01 | PARTIAL | R5-CONNECT | BLOCKED |
| SSL-01-005 | Établir L2 Password r5 avec trafic TCP depuis le TAP | AUTH-01, NET-01 | PASS | R5-TCP | BLOCKED |
| SSL-01-006 | Recevoir un bail DHCP L2 correspondant à la MAC du TAP et au serveur | NET-01 | PASS | R3-TRAFFIC | BLOCKED |
| SSL-01-007 | Résoudre le nom du pair avec le DNS reçu et la résolution ordinaire | NET-01 | PASS | R3-TRAFFIC | BLOCKED |
| SSL-01-008 | Échanger ICMP IPv4 dans les deux sens sur le L2 | NET-01 | PASS | R3-TRAFFIC | BLOCKED |
| SSL-01-009 | Échanger TCP IPv4 dans les deux sens avec contenu vérifié | NET-01 | NOT RUN | ? | BLOCKED |
| SSL-01-010 | Échanger UDP applicatif IPv4 à travers le L2 | NET-01 | NOT RUN | ? | BLOCKED |
| SSL-01-011 | Faire circuler ARP dans les deux sens | NET-01 | PARTIAL | R5-TCP | BLOCKED |
| SSL-01-012 | Faire circuler les trames de diffusion Ethernet autorisées | NET-01 | NOT RUN | ? | BLOCKED |
| SSL-01-013 | Faire circuler les trames multicast autorisées | NET-01 | NOT RUN | ? | BLOCKED |
| SSL-01-014 | Échanger IPv6 dans les deux sens sur le L2 | NET-01 | NOT RUN | ? | BLOCKED |
| SSL-01-015 | Configurer et utiliser un accès VLAN access choisi par administrateur | NET-02 | PARTIAL | R3-BRIDGE | BLOCKED |
| SSL-01-016 | Capturer les trames trunk 802.1Q sur une carte physique | NET-02 | NOT RUN | ? | BLOCKED |
| SSL-01-017 | Refuser un VLAN non autorisé sans fuite | NET-02 | NOT RUN | ? | BLOCKED |
| SSL-01-018 | Isoler effectivement le trafic entre deux hubs | NET-01, NET-02 | NOT RUN | ? | BLOCKED |
| SSL-01-019 | Configurer un pont physique explicitement sans pont automatique | NET-01, AGENTS | PARTIAL | R3-BRIDGE | BLOCKED |
| SSL-01-020 | Fermer le VPN par OFF sans laisser de ressources réseau de session | UX-02 | FAIL | OFF | BLOCKED |
| SSL-01-021 | Retirer l’adresse DHCP du TAP après OFF | NET-01 | FAIL | OFF | BLOCKED |
| SSL-01-022 | Retirer le DNS de session du TAP après OFF | NET-01 | FAIL | OFF | BLOCKED |
| SSL-01-023 | Retirer les routes de session du TAP après OFF | NET-01 | FAIL | OFF | BLOCKED |
| SSL-01-024 | Préserver les autres interfaces lors de OFF | NET-01 | NOT RUN | ? | BLOCKED |
| SSL-01-025 | Refuser de modifier une configuration TAP préexistante étrangère | NET-01 | NOT RUN | ? | BLOCKED |
| SSL-01-026 | Refuser le nettoyage si identité TAP ou MAC diffère | NET-01 | NOT RUN | ? | BLOCKED |
| SSL-01-027 | Refuser le nettoyage si bail ou serveur DHCP a changé | NET-01 | NOT RUN | ? | BLOCKED |
| SSL-01-028 | Refuser le nettoyage si DNS ou route a changé | NET-01 | NOT RUN | ? | BLOCKED |
| SSL-01-029 | Conserver le journal et signaler un nettoyage incertain | NET-01, CONF-02 | NOT RUN | ? | BLOCKED |
| SSL-01-030 | Reprendre sans suppression ambiguë après interruption du journal TAP | NET-01, CONF-02 | NOT RUN | ? | BLOCKED |
| SSL-01-031 | Restituer sans toucher la configuration étrangère après intervention concurrente | NET-01 | NOT RUN | ? | BLOCKED |
| SSL-01-032 | Réaliser ON depuis le mode simple jusqu’au trafic réel | UX-02 | PARTIAL | UI | BLOCKED |
| SSL-01-033 | Réaliser OFF depuis le mode simple jusqu’à restitution complète | UX-02 | FAIL | OFF | BLOCKED |
| SSL-01-034 | Piloter le service depuis un utilisateur Windows standard autorisé | UX-02, MAN-01 | NOT RUN | ? | BLOCKED |
| SSL-01-035 | Refuser ON/OFF à un utilisateur Windows non autorisé | UX-02, MAN-01 | NOT RUN | ? | BLOCKED |
| SSL-01-036 | Passer du mode simple au mode avancé selon les droits | UX-02 | NOT RUN | ? | BLOCKED |
| SSL-01-037 | Refuser le mode avancé lorsque la politique le retire | MAN-01 | NOT RUN | ? | BLOCKED |
| SSL-01-038 | Retrouver état et durée après fermeture puis réouverture depuis la zone de notification | UX-02 | PARTIAL | UI | BLOCKED |
| SSL-01-039 | Notifier réellement connexion et déconnexion au bon utilisateur | UX-02 | PARTIAL | UI | BLOCKED |
| SSL-01-040 | Présenter des erreurs compréhensibles et sans secret dans le client | UX-02, AUTH-02 | NOT RUN | ? | BLOCKED |
| SSL-01-041 | Vérifier langues FR et EN du parcours de connexion et des erreurs | UX-02 | NOT RUN | ? | NOT RUN |
| SSL-01-042 | Vérifier thèmes et mise à l’échelle DPI du client | UX-02 | NOT RUN | ? | NOT RUN |
| SSL-01-043 | Choisir L2 ou L3 à la connexion avec le profil approprié | AGENTS | NOT RUN | ? | BLOCKED |
| SSL-01-044 | Refuser le mode L2 lorsque le droit explicite est absent | AGENTS, NET-01 | NOT RUN | ? | BLOCKED |
| SSL-01-045 | Refuser le mode L3 lorsque le droit explicite est absent | AGENTS, NET-03 | NOT RUN | ? | BLOCKED |
| SSL-01-046 | Appliquer un profil machine imposé même fenêtre fermée | MAN-01 | NOT RUN | ? | BLOCKED |
| SSL-01-047 | Refuser la modification du profil lorsque la politique machine l’interdit | MAN-01 | NOT RUN | ? | BLOCKED |
| SSL-01-048 | Refuser OFF lorsque la politique machine l’interdit | MAN-01 | NOT RUN | ? | BLOCKED |
| SSL-01-049 | Refuser une politique machine illisible ou falsifiée | MAN-01, SEC-01 | NOT RUN | ? | BLOCKED |
| SSL-01-050 | Reprendre après remplacement valide de la politique machine | MAN-01 | NOT RUN | ? | BLOCKED |
| SSL-01-051 | Distribuer et appliquer la politique client par GPO | MAN-01 | NOT RUN | ? | NOT RUN |
| SSL-01-052 | Distribuer et appliquer la politique client par MDM | MAN-01 | NOT RUN | ? | NOT RUN |
| SSL-01-053 | Démarrer Always On avant ouverture de session avec identité machine autorisée | MAN-01, 12.2 | NOT RUN | ? | NOT RUN |
| SSL-01-054 | Refuser Always On avant session si seul un profil utilisateur est autorisé | MAN-01 | NOT RUN | ? | NOT RUN |
| SSL-01-055 | Vérifier droits délégués et expiration des dérogations client | MAN-01 | NOT RUN | ? | NOT RUN |

## SSL-02 — L3 et transport

| ID | Critère ou refus | Référence mandat | Historique H | Preuve H | Candidat C |
|---|---|---|---|---|---|
| SSL-02-001 | Installer et charger le pilote Wintun officiel signé | NET-03, OPS-01 | NOT RUN | ? | NOT RUN |
| SSL-02-002 | Établir une session L3 IPv4 autorisée sur Wintun | NET-03 | NOT RUN | ? | NOT RUN |
| SSL-02-003 | Échanger IPv4 client vers pair sur L3 | NET-03 | NOT RUN | ? | NOT RUN |
| SSL-02-004 | Échanger IPv4 pair vers client sur L3 | NET-03 | NOT RUN | ? | NOT RUN |
| SSL-02-005 | Échanger IPv6 L3 si cette capacité est effectivement livrée | NET-03 | NOT RUN | ? | NOT RUN |
| SSL-02-006 | Appliquer exactement les routes L3 autorisées | NET-03 | NOT RUN | ? | NOT RUN |
| SSL-02-007 | Refuser les routes L3 hors droits ou en conflit | NET-03 | NOT RUN | ? | NOT RUN |
| SSL-02-008 | Appliquer les DNS L3 autorisés | NET-03 | NOT RUN | ? | NOT RUN |
| SSL-02-009 | Appliquer la résolution DNS split prévue | 11.2 | NOT RUN | ? | NOT RUN |
| SSL-02-010 | Restituer les routes L3 après OFF | 11.2 | NOT RUN | ? | NOT RUN |
| SSL-02-011 | Restituer les DNS L3 après OFF | 11.2 | NOT RUN | ? | NOT RUN |
| SSL-02-012 | Restituer routes et DNS L3 après perte de transport | 11.2 | NOT RUN | ? | NOT RUN |
| SSL-02-013 | Refuser d’écraser une route ou un DNS préexistant étranger | NET-03 | NOT RUN | ? | NOT RUN |
| SSL-02-014 | Refuser le retrait d’une route ou d’un DNS devenu divergent | NET-03 | NOT RUN | ? | NOT RUN |
| SSL-02-015 | Bloquer la reprise L3 si nettoyage OS incertain | CONF-02, 12.2 | NOT RUN | ? | NOT RUN |
| SSL-02-016 | Négocier réellement TLS 1.3/TCP sur le port configuré | 12.1 | PARTIAL | R5-CONNECT | BLOCKED |
| SSL-02-017 | Transporter des trames L2 via TLS/TCP avec trafic applicatif | 12.1 | PASS | R5-TCP | BLOCKED |
| SSL-02-018 | Transporter du trafic L3 via TLS/TCP avec preuve applicative | 12.1, NET-03 | NOT RUN | ? | NOT RUN |
| SSL-02-019 | Prouver le port TCP 443 sur le trajet du tunnel par capture | 12.1 | NOT RUN | ? | NOT RUN |
| SSL-02-020 | Prendre en compte un port TLS administrateur différent de 443 | NET-01 | NOT RUN | ? | NOT RUN |
| SSL-02-021 | Refuser sans écraser un écouteur lorsque le port est occupé | CONF-01 | NOT RUN | ? | NOT RUN |
| SSL-02-022 | Conserver SSTP et SoftEther sans collision pendant le SSL-VPN | OPS-02 | NOT RUN | ? | NOT RUN |
| SSL-02-023 | Utiliser une cible TCP de secours après indisponibilité réseau admissible | HA-05, NET-01 | NOT RUN | ? | NOT RUN |
| SSL-02-024 | Ne pas essayer le secours après erreur TLS ou de révocation | SEC-01 | NOT RUN | ? | NOT RUN |
| SSL-02-025 | Ne pas essayer le secours après refus d’admission ou de politique | SEC-01 | NOT RUN | ? | NOT RUN |
| SSL-02-026 | Revenir au principal à une nouvelle connexion sans interrompre le secours actif | HA-05 | NOT RUN | ? | NOT RUN |
| SSL-02-027 | Traverser un proxy HTTPS autorisé avec trafic VPN réel | WSS/proxy | NOT RUN | ? | NOT RUN |
| SSL-02-028 | Refuser la connexion si le proxy requis est injoignable ou invalide | WSS/proxy | NOT RUN | ? | NOT RUN |
| SSL-02-029 | Transporter le VPN réel sur WSS et non seulement la gestion WSS | WSS/proxy | NOT RUN | ? | NOT RUN |
| SSL-02-030 | Vérifier MTU et absence de fragmentation anormale sur L2 | NET-04 | NOT RUN | ? | NOT RUN |
| SSL-02-031 | Vérifier MTU et absence de fragmentation anormale sur L3 | NET-04 | NOT RUN | ? | NOT RUN |
| SSL-02-032 | Mesurer débit bidirectionnel du tunnel avec référence directe | PERF-01 | NOT RUN | ? | NOT RUN |
| SSL-02-033 | Mesurer latence et pertes en conditions de référence | PERF-01 | NOT RUN | ? | NOT RUN |
| SSL-02-034 | Mesurer comportement sous pertes et charge imposées | PERF-01 | NOT RUN | ? | NOT RUN |
| SSL-02-035 | Mesurer stabilité prolongée et consommation CPU | PERF-01 | NOT RUN | ? | NOT RUN |
| SSL-02-036 | Reconnecter manuellement après coupure avec nouveau trafic | 12.2 | PARTIAL | CUT-MANUAL | BLOCKED |
| SSL-02-037 | Reconnecter automatiquement Password après retour du transport | 12.2 | FAIL | CUT | BLOCKED |
| SSL-02-038 | Retrouver un trafic TCP réel après reconnexion automatique | 12.2 | BLOCKED | CUT | BLOCKED |
| SSL-02-039 | Retirer l’adresse DHCP après perte de transport | 12.2 | FAIL | CUT | BLOCKED |
| SSL-02-040 | Retirer le DNS IPv4 après perte de transport | 12.2 | FAIL | CUT | BLOCKED |
| SSL-02-041 | Retirer les routes TAP après perte de transport | 12.2 | NOT RUN | ? | BLOCKED |
| SSL-02-042 | Couper immédiatement les trames lors de la perte de transport | 12.2 | PARTIAL | CUT | BLOCKED |
| SSL-02-043 | Ne jamais afficher Connected sans session et trafic effectivement vérifiables | 12.2 | NOT RUN | ? | BLOCKED |
| SSL-02-044 | Effectuer une nouvelle authentification complète à la reconnexion | 12.2 | NOT RUN | ? | NOT RUN |
| SSL-02-045 | Refuser la reconnexion en cas de révocation ou CRL indisponible | 12.2 | NOT RUN | ? | NOT RUN |
| SSL-02-046 | Reprendre après mise en veille et réveil Windows | 12.2 | NOT RUN | ? | NOT RUN |
| SSL-02-047 | Reprendre après hibernation et réveil Windows | 12.2 | NOT RUN | ? | NOT RUN |
| SSL-02-048 | Reprendre après changement d’interface ou d’adresse physique | HA-12 | NOT RUN | ? | NOT RUN |
| SSL-02-049 | Bascule TLS sur deux nœuds avec nouvelle authentification | 12.3, OPS-02 | NOT RUN | ? | NOT RUN |
| SSL-02-050 | Refuser deux propriétaires actifs en partition ambiguë | 12.3 | NOT RUN | ? | NOT RUN |
| SSL-02-051 | Vérifier fencing et témoin indépendants avant promotion | 12.3 | NOT RUN | ? | NOT RUN |
| SSL-02-052 | Mesurer délai et effet sur les sessions lors d’une bascule HA | 12.3, OPS-02 | NOT RUN | ? | NOT RUN |
| SSL-02-053 | Qualifier le site-à-site sans interrompre le SSL-VPN | OPS-02 | NOT RUN | ? | NOT RUN |

## SSL-03 — identité et sécurité

| ID | Critère ou refus | Référence mandat | Historique H | Preuve H | Candidat C |
|---|---|---|---|---|---|
| SSL-03-001 | Créer un compte Password depuis le Web avec identifiant et mot de passe | AUTH-01 | PARTIAL | R3-RECETTE | BLOCKED |
| SSL-03-002 | Connecter Password standard sans certificat client obligatoire | AUTH-01 | PARTIAL | R5-TCP | BLOCKED |
| SSL-03-003 | Refuser un mot de passe erroné avec TLS et serveur validés | AUTH-02 | PARTIAL | ROTATION | BLOCKED |
| SSL-03-004 | Limiter effectivement des tentatives de mot de passe répétées | AUTH-02 | NOT RUN | ? | BLOCKED |
| SSL-03-005 | Changer le mot de passe et fermer la session précédente | AUTH-03 | PARTIAL | ROTATION | BLOCKED |
| SSL-03-006 | Refuser l’ancien mot de passe après rotation avec cause d’admission établie | AUTH-03 | PARTIAL | ROTATION | BLOCKED |
| SSL-03-007 | Accepter le nouveau mot de passe et établir du trafic | AUTH-03 | PASS | R5-TCP | BLOCKED |
| SSL-03-008 | Désactiver un compte et interrompre une session active avec trafic | AUTH-03 | PARTIAL | REVOCATION | BLOCKED |
| SSL-03-009 | Refuser une nouvelle session au compte désactivé avec cause établie | AUTH-03 | PARTIAL | REVOKED | BLOCKED |
| SSL-03-010 | Maintenir le refus du compte désactivé après redémarrage serveur | AUTH-03 | PARTIAL | REVOKED | BLOCKED |
| SSL-03-011 | Ne jamais conserver ni journaliser le mot de passe en clair | AUTH-02 | NOT RUN | ? | NOT RUN |
| SSL-03-012 | Vérifier stockage Password avec KDF adapté et paramètres protégés | AUTH-01 | NOT RUN | ? | NOT RUN |
| SSL-03-013 | Authentifier un compte AD du domaine parent sans certificat client imposé | AUTH-04 | NOT RUN | ? | NOT RUN |
| SSL-03-014 | Authentifier un compte AD du domaine enfant ou de confiance | AUTH-04 | NOT RUN | ? | NOT RUN |
| SSL-03-015 | Autoriser un membre d’un groupe AD autorisé | AUTH-04 | NOT RUN | ? | NOT RUN |
| SSL-03-016 | Refuser un utilisateur AD hors groupe autorisé | AUTH-04 | NOT RUN | ? | NOT RUN |
| SSL-03-017 | Retirer une autorisation après changement de groupe AD | AUTH-04 | NOT RUN | ? | NOT RUN |
| SSL-03-018 | Refuser sans accès indu si l’annuaire AD est indisponible | AUTH-04 | NOT RUN | ? | NOT RUN |
| SSL-03-019 | Rétablir l’authentification AD après retour de l’annuaire | AUTH-04 | NOT RUN | ? | NOT RUN |
| SSL-03-020 | Authentifier par serveur RADIUS/RadSec réel configuré | AUTH-05 | NOT RUN | RADSEC | NOT RUN |
| SSL-03-021 | Refuser un mot de passe rejeté par RADIUS | AUTH-05 | NOT RUN | RADSEC | NOT RUN |
| SSL-03-022 | Refuser sans accès indu si le serveur RADIUS est indisponible | AUTH-05 | NOT RUN | ? | NOT RUN |
| SSL-03-023 | Gérer un challenge RADIUS selon le contrat livré | AUTH-05 | NOT RUN | ? | NOT RUN |
| SSL-03-024 | Configurer et vérifier la portée et la révocation des droits RADIUS | AUTH-05 | NOT RUN | ? | NOT RUN |
| SSL-03-025 | Authentifier par certificat client individuel avec preuve de possession | AUTH-05 | NOT RUN | ? | NOT RUN |
| SSL-03-026 | Authentifier par certificat signé par une CA configurée | AUTH-05 | NOT RUN | ? | NOT RUN |
| SSL-03-027 | Authentifier par certificat et mot de passe lorsque ce mode est choisi | AUTH-05 | NOT RUN | ? | NOT RUN |
| SSL-03-028 | Refuser un certificat client expiré | AUTH-05 | NOT RUN | ? | NOT RUN |
| SSL-03-029 | Refuser un certificat client non approuvé | AUTH-05 | NOT RUN | ? | NOT RUN |
| SSL-03-030 | Refuser un certificat client révoqué | AUTH-05 | NOT RUN | ? | NOT RUN |
| SSL-03-031 | Refuser un certificat client sans preuve de possession | AUTH-05 | NOT RUN | ? | NOT RUN |
| SSL-03-032 | Refuser une autorité de certificat client non autorisée | AUTH-05 | NOT RUN | ? | NOT RUN |
| SSL-03-033 | Valider la chaîne du certificat TLS serveur sur le trajet VPN réel | AUTH-02, 12.1 | NOT RUN | ? | NOT RUN |
| SSL-03-034 | Refuser un nom DNS de certificat serveur différent | AUTH-02 | NOT RUN | ? | NOT RUN |
| SSL-03-035 | Refuser une chaîne serveur non approuvée | AUTH-02 | NOT RUN | ? | NOT RUN |
| SSL-03-036 | Refuser un certificat serveur expiré | AUTH-02 | NOT RUN | ? | NOT RUN |
| SSL-03-037 | Refuser un certificat serveur révoqué | AUTH-02 | NOT RUN | ? | NOT RUN |
| SSL-03-038 | Refuser lorsque le statut de révocation serveur est indisponible | AUTH-02, 12.2 | NOT RUN | ? | NOT RUN |
| SSL-03-039 | Refuser un usage EKU serveur incorrect | AUTH-02 | NOT RUN | ? | NOT RUN |
| SSL-03-040 | Refuser une empreinte serveur non autorisée | AUTH-02 | NOT RUN | ? | NOT RUN |
| SSL-03-041 | Vérifier chaque cible TLS de secours avec sa propre confiance | AUTH-02, HA-05 | NOT RUN | ? | NOT RUN |
| SSL-03-042 | Refuser ALPN ou négociation TLS non conformes | 12.1 | NOT RUN | ? | NOT RUN |
| SSL-03-043 | Refuser par défaut toute connexion anonyme ou sans configuration | AUTH-01, SEC-01 | NOT RUN | ? | NOT RUN |
| SSL-03-044 | Appliquer une ACL autorisée et observer le trafic permis | CONF-01, NET-03 | NOT RUN | ? | NOT RUN |
| SSL-03-045 | Refuser un flux interdit par ACL | NET-03 | NOT RUN | ? | NOT RUN |
| SSL-03-046 | Refuser un utilisateur hors hub ou hors portée de droits | AUTH-04, NET-02 | NOT RUN | ? | NOT RUN |
| SSL-03-047 | Appliquer la modification d’un compte et observer la révision moteur | CONF-01 | PARTIAL | R5-RIGHTS | NOT RUN |
| SSL-03-048 | Appliquer la modification d’un groupe et observer la révision moteur | CONF-01 | NOT RUN | ? | NOT RUN |
| SSL-03-049 | Appliquer la modification d’un VLAN et observer la révision moteur | CONF-01 | PARTIAL | R3-BRIDGE | NOT RUN |
| SSL-03-050 | Appliquer la modification d’une ACL et observer la révision moteur | CONF-01 | NOT RUN | ? | NOT RUN |
| SSL-03-051 | Refuser une politique signée falsifiée | SEC-01 | NOT RUN | ? | NOT RUN |
| SSL-03-052 | Refuser le rejeu ou rollback d’une politique antérieure | SEC-01 | NOT RUN | ? | NOT RUN |
| SSL-03-053 | Refuser un checkpoint divergent | SEC-01 | NOT RUN | ? | NOT RUN |
| SSL-03-054 | Refuser un renouvellement de politique non autorisé | CONF-02 | NOT RUN | ? | NOT RUN |
| SSL-03-055 | Renouveler avant expiration et observer les droits au moteur | CONF-02 | NOT RUN | ? | NOT RUN |
| SSL-03-056 | Ne pas réactiver de droits révoqués lors d’un rollback | CONF-02, SEC-01 | NOT RUN | ? | NOT RUN |
| SSL-03-057 | Faire respecter le RBAC de gestion et refuser un rôle insuffisant | SEC-01, UX-01 | NOT RUN | ? | NOT RUN |
| SSL-03-058 | Séparer privilèges et protéger clés privées des services | SEC-01 | NOT RUN | ? | NOT RUN |
| SSL-03-059 | Produire un audit sans identifiants ni secrets de session | AUTH-02, SEC-01 | NOT RUN | ? | NOT RUN |

## SSL-04 — maintenance

| ID | Critère ou refus | Référence mandat | Historique H | Preuve H | Candidat C |
|---|---|---|---|---|---|
| SSL-04-001 | Installer un MSI client signé sur Windows 11 vierge | OPS-01 | NOT RUN | ? | NOT RUN |
| SSL-04-002 | Installer un MSI client signé sur Windows Server 2025 vierge | OPS-01 | NOT RUN | ? | NOT RUN |
| SSL-04-003 | Installer un MSI serveur signé sur Windows Server 2025 vierge | OPS-01 | PARTIAL | MSI-FRESH | NOT RUN |
| SSL-04-004 | Installation vierge sans hubs, droits, clients ni politique métier activés | OPS-01, AGENTS | PARTIAL | MSI-FRESH | NOT RUN |
| SSL-04-005 | Mettre à niveau le serveur provisionné en conservant ses droits et son trafic | OPS-MSI-01 | PASS | MSI-UPGRADE | PARTIAL : droits observés, trafic non testé ([preuve](UPGRADE-SERVER-155.md)) |
| SSL-04-006 | Mettre à niveau le client en conservant ses profils et son accès complet | OPS-01 | PARTIAL | MSI-CLIENT | NOT RUN |
| SSL-04-007 | Réparer une installation MSI client sans perte de configuration | OPS-01 | NOT RUN | ? | NOT RUN |
| SSL-04-008 | Réparer une installation MSI serveur sans perte de configuration | OPS-01 | NOT RUN | ? | NOT RUN |
| SSL-04-009 | Désinstaller le client en conservant les données selon le choix administrateur | OPS-01 | NOT RUN | ? | NOT RUN |
| SSL-04-010 | Désinstaller complètement le client et retirer ses ressources propres | OPS-01 | NOT RUN | ? | NOT RUN |
| SSL-04-011 | Désinstaller complètement le serveur et permettre une réinstallation vierge | OPS-01 | NOT RUN | ? | NOT RUN |
| SSL-04-012 | Préserver les objets et services extérieurs pendant désinstallation | OPS-01, OPS-02 | NOT RUN | ? | NOT RUN |
| SSL-04-013 | Migrer les profils et autorisations Windows d’une version cliente antérieure | OPS-01 | NOT RUN | ? | NOT RUN |
| SSL-04-014 | Restaurer profils et autorisations si la migration client échoue | OPS-01 | NOT RUN | ? | NOT RUN |
| SSL-04-015 | Rejouer une mise à niveau serveur sans reçu en attente | OPS-MSI-01 | PARTIAL | MSI-UPGRADE | NOT RUN |
| SSL-04-016 | Conserver les octets du reçu en attente pendant la mise à niveau | OPS-MSI-01 | PARTIAL | MSI-RECEIPT | NOT RUN |
| SSL-04-017 | Reprendre une transaction de droits en attente et observer la révision moteur | OPS-MSI-01 | PARTIAL | MSI-RECEIPT | NOT RUN |
| SSL-04-018 | Refuser un reçu de droits altéré | OPS-MSI-01 | NOT RUN | ? | NOT RUN |
| SSL-04-019 | Refuser une portée ou une autorité de reçu incohérente | OPS-MSI-01 | NOT RUN | ? | NOT RUN |
| SSL-04-020 | Refuser une transition ou un état de reçu non pris en charge | OPS-MSI-01 | NOT RUN | ? | NOT RUN |
| SSL-04-021 | Interrompre la mise à niveau avant commit et reprendre sans perte | OPS-MSI-01 | NOT RUN | ? | NOT RUN |
| SSL-04-022 | Interrompre pendant substitution de fichiers puis restaurer | OPS-MSI-01 | NOT RUN | ? | NOT RUN |
| SSL-04-023 | Interrompre pendant reprise des droits puis reprendre une fois | OPS-MSI-01 | NOT RUN | ? | NOT RUN |
| SSL-04-024 | Exécuter le rollback natif du nouveau MSI serveur | OPS-MSI-01 | NOT RUN | ? | NOT RUN |
| SSL-04-025 | Exécuter le rollback natif du nouveau MSI client | OPS-01 | NOT RUN | ? | NOT RUN |
| SSL-04-026 | Refuser un rollback qui réactive des droits révoqués | OPS-MSI-01, SEC-01 | NOT RUN | ? | NOT RUN |
| SSL-04-027 | Rétablir exactement fichiers, propriétaires, ACL et services après rollback | OPS-01 | FAIL | INCIDENT | NOT RUN |
| SSL-04-028 | Détecter et bloquer une restauration ou un journal de maintenance incertain | OPS-01 | PARTIAL | INCIDENT | NOT RUN |
| SSL-04-029 | Préserver Secure Boot activé pendant l’installation et la recette | OPS-01 | PARTIAL | MSI-FRESH | NOT RUN |
| SSL-04-030 | Préserver HVCI activé pendant l’installation et la recette | OPS-01 | NOT RUN | MSI-FRESH | NOT RUN |
| SSL-04-031 | Vérifier signature et révocation des pilotes réellement installés | OPS-01 | NOT RUN | ? | NOT RUN |
| SSL-04-032 | Documenter licences et droits de redistribution TAP et Wintun | OPS-01 | NOT RUN | ? | NOT RUN |
| SSL-04-033 | Préserver les écoutes SSL lors de la coexistence des autres VPN | OPS-02 | NOT RUN | ? | NOT RUN |
| SSL-04-034 | Préserver les services SoftEther, SSTP et IPsec existants | OPS-02 | NOT RUN | ? | NOT RUN |
| SSL-04-035 | Appliquer une mise à jour sans interruption indue des sessions | OPS-02 | NOT RUN | ? | NOT RUN |
| SSL-04-036 | Restaurer une configuration valide après échec de mise à jour | OPS-01, CONF-02 | NOT RUN | ? | NOT RUN |
| SSL-04-037 | Assurer la reprise des quatre services client et de leurs dépendances | OPS-01 | NOT RUN | ? | NOT RUN |
| SSL-04-038 | Refuser le démarrage avec identité, chemin ou ACL de service divergents | OPS-01 | NOT RUN | ? | NOT RUN |
| SSL-04-039 | Valider les états Web Appliqué, En attente et Erreur contre le moteur | CONF-01, CONF-02 | NOT RUN | ? | NOT RUN |
| SSL-04-040 | Administrer les opérations ordinaires sans manipulation manuelle de politique signée | UX-01 | NOT RUN | ? | NOT RUN |
| SSL-04-041 | Sauvegarder et restaurer les données produit en conservant la chaîne de confiance | OPS-01 | NOT RUN | ? | NOT RUN |
| SSL-04-042 | Vérifier Secure Boot/HVCI et ACL après réinstallation et redémarrage | OPS-01 | NOT RUN | ? | NOT RUN |
| SSL-04-043 | Mettre à jour et révoquer les modules et pilotes selon leurs dépendances | OPS-01, AGENTS | NOT RUN | ? | NOT RUN |
| SSL-04-044 | Refuser une mise à jour ou un composant non signé ou non approuvé | OPS-01, SEC-01 | NOT RUN | ? | NOT RUN |
| SSL-04-045 | Qualifier une mise à jour progressive et un retour arrière sur deux nœuds HA | OPS-02, 12.3 | NOT RUN | ? | NOT RUN |

Les refus et succès sont indépendants : par exemple, une session positive ne prouve ni le refus d'un utilisateur hors groupe, ni le rejet d'un certificat révoqué. Les exigences OpenVPN, SSTP, IKEv2, L2TP/IPsec et WireGuard restent des chantiers séparés suspendus selon le [registre des décisions](../../context/DECISIONS.md) ; leur coexistence et la non-régression des services existants figurent dans SSL-02/04, sans compter une qualification de ces passerelles comme PASS SSL.

**Preuves diagnostiques hors dénominateur.** Les renouvellement/libération DHCP manuels P0 ont réussi avec le média TAP actif, tandis que la sonde sans relais a retourné WMI 0 puis conservé `uncertain` sur ses observations DNS IPv6 : [renouvellement](p0-dhcp-renew.json) · [libération](p0-dhcp-release.json) · [sonde](../ssl-vpn-final-client-20261202/tap-no-relay-result.json) · [après](../ssl-vpn-final-client-20261202/tap-no-relay-after.json). Ils ne valident pas OFF automatique, perte transport, reprise ou propriété durable.

## Incident P0 — retour arrière incomplet

**Dernier relevé disponible : 2 décembre 2026 à 18:23:48 UTC**, sur `KVP-P0-CLIENT` / VM `KVP-SSL-P0-CLIENT`, GUID `6ea7a841-899e-4635-be76-39f0795ee371` selon le [reçu de cible](../ssl-vpn-final-client-20261202/vm-created-CLIENT.json). Aucune nouvelle observation n'est faite par cette matrice.

L'essai de substitution temporaire du composant `dad24c3c` a été arrêté en phase `apply`, avant l'authentification et avant la coupure de transport. Les octets de `C:\Program Files\Kermaria VPN\Client\service\Kermaria.Agent.dll` ont été remis à l'empreinte originale `8325C4CAFCA98DB15FFCF44C4E359170600FF69655957C677D5D1EB644D564F7`, signature `Valid` du signataire `77931DA59EA5084AA8538C084B816C2CBFEEA034`. **Le retour arrière n'est pas complet** : l'ACL relue diffère du reçu, et une tentative de restauration de l'ACL a été refusée par Windows : « L'identificateur de sécurité ne peut pas être le propriétaire de cet objet. » Les preuves ne détaillent pas le premier échec `apply` au-delà de l'erreur distante ; ne pas lui attribuer une cause non attestée. [Synthèse](../ssl-vpn-final-client-20261202/password-reconnect-native-dad24c3c/summary.json) · [diagnostic ACL](../ssl-vpn-final-client-20261202/password-reconnect-rollback-acl-diagnostic.json) · [refus consigné](SUIVI.md) · [état après refus](../ssl-vpn-final-client-20261202/password-reconnect-rollback-refused.json).

Le reçu de sauvegarde désigne l'opération `414c87e6e16549b4944e2613d2a4248f` et la copie originale signée :

```text
C:\Kermaria-P0-Staging\PasswordReconnect-dad24c3c-414c87e6e16549b4944e2613d2a4248f\original.dll
C:\Kermaria-P0-Staging\PasswordReconnect-dad24c3c-414c87e6e16549b4944e2613d2a4248f\rollback-receipt.json
C:\Kermaria-P0-Staging\PasswordReconnect-dad24c3c-414c87e6e16549b4944e2613d2a4248f\transaction.jsonl
```

La copie a été relue avec le même SHA-256, une signature `Valid` et un flush confirmé : [sauvegarde](../ssl-vpn-final-client-20261202/password-reconnect-component-backup.json) · [confirmation durable](../ssl-vpn-final-client-20261202/password-reconnect-backup-durable.json). Une copie `atomic-original.dll` du même hash a aussi été constatée dans le [diagnostic](../ssl-vpn-final-client-20261202/password-reconnect-rollback-acl-diagnostic.json). Le reçu, les deux copies et les journaux doivent être préservés.

L'ACL attendue au reçu a pour propriétaire et groupe `SYSTEM`, avec la DACL exacte suivante ; l'ACL actuelle a un propriétaire Administrateurs et une DACL différente :

```text
O:SYG:SYD:AI(A;ID;FA;;;SY)(A;ID;FA;;;BA)(A;ID;0x1200a9;;;BU)(A;ID;0x1200a9;;;AC)(A;ID;0x1200a9;;;S-1-15-2-2)
```

Le journal de transaction se termine par `restore_acl_intent`, sans `restore_acl_confirmed` ni `restore_complete`, SHA-256 `3433C5535FD3C13CCACCAE71B96880A1CCF3F33C242B8C578E82A2B90D5CE5A4` au relevé. À cette date, `KermariaVpnClientTunnel` était `Stopped`; superviseur, politique et gestionnaire de barre d'état étaient `Running`; updater `Stopped` et désactivé ; TAP déconnecté ; adaptateur virtuel de transport `Up`. La joignabilité TCP 443 n'a pas été mesurée après le refus. [État et journal](../ssl-vpn-final-client-20261202/password-reconnect-rollback-refused.json).

Pour une intervention habilitée, les vérifications à enregistrer sont :

1. Reconfirmer l'identité de la VM, le chemin exact, le reçu et l'intégrité de la sauvegarde et du journal ; relever l'état courant avant intervention, sans effacer ni rejouer la transaction.
2. Par une procédure approuvée par le propriétaire et une identité habilitée à rétablir ce propriétaire, ce groupe et cette DACL, restaurer **exactement** l'ACL du reçu. Le refus précédent ne doit pas être contourné ; si la procédure est refusée ou donne un résultat ambigu, maintenir le service arrêté.
3. Relire et comparer l'ACL entière au reçu, puis vérifier SHA-256 et signature du DLL original. Comparer les 204 fichiers du répertoire au [prévol initial](../ssl-vpn-final-client-20261202/password-reconnect-component-preflight.json), sans écraser un fichier divergent.
4. Après concordance, vérifier les noms, comptes, chemins, SDDL et dépendances SCM, puis rétablir l'état de service autorisé par la procédure. Relever les quatre services, l'updater, l'IPC, le TAP, l'interface virtuelle privée et TCP 443 ; conserver le journal et les preuves. Une simple observation `Running` ne valide pas le trafic VPN.

**Question au propriétaire : quelle identité habilitée et quelle procédure approuvée doivent rétablir l'ACL exacte de ce fichier sur P0, puis vérifier la remise en service ?** Aucun nouveau test ou MSI ne doit être appliqué sur ce client avant résolution et preuve du retour arrière.

## Instruction de packaging actuelle

L'instruction explicite du propriétaire autorise désormais des MSI **LAB signés** depuis la branche par une voie ciblée et traçable, avec garde officielle préservée. Elle remplace la restriction historique de calendrier de build décrite dans le [suivi](SUIVI.md) ; elle ne constitue ni une preuve qu'un MSI candidat a été construit, ni une autorisation de production, ni une résolution de l'incident P0.
