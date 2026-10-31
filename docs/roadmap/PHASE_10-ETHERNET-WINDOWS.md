# Phase 10 — premier tunnel Ethernet entre Windows

**Statut : préparation `LAB_ONLY`.** Aucun pilote n'est autorisé à être installé pour l'instant. Voir [la topologie, les gates, la recette et le retour arrière](../PHASE10-TOPOLOGIE-RECETTE-WINDOWS.md).

## Prérequis

- Phase 9 : build WDK réel, diagnostics corrigés, INF vérifié, paquet et méthode de signature acceptables avec Secure Boot et HVCI conservés.
- Deux VM Windows de test distinctes de la VM de construction, identifiées par UUID, sans domaine ni accès au réseau de production. Vérifier la capacité disponible de l'hôte avant création et démarrage.
- Deux chemins de contrôle privés distincts, sans chemin L2/IP direct entre A et B. Un vSwitch Private **commun** à A et B permettrait un ping direct et invaliderait la preuve du tunnel.
- Autorisation d'installation du pilote **explicite et distincte** de la part de l'utilisateur, après présentation des VM précises, des identifiants du paquet et du plan de retour arrière. La compilation ne vaut pas cette autorisation.

## Lots

1. **Miniport et instances** — initialisation, attributs Ethernet, OID, TX/RX NBL, pause/restart/halt, annulation et files bornées ; plusieurs instances avec GUID/MAC distincts, persistance et suppression ciblée. Tests de saturation et retrait PnP.
2. **Service et transport** — IPC service↔pilote versionné et borné, DACL et vérification des droits, séparation des profils machine/utilisateur ; liaison réelle à QUIC Streams, à l'orchestrateur serveur et au Virtual Hub L2. L'admission reste liée au certificat, à l'organisation, au hub, au port, au VLAN, à la MAC et aux ACL sous politique Ed25519 v2 à révision monotone.
3. **Recette Windows** — `Get-NetAdapter`, ARP issu de la pile Windows, ping IPv4 3/3 A→B et B→A, puis TCP/UDP, captures Ethernet/QUIC, refus inter-organisations, déconnexion, redémarrage, latence/débit/pertes et rollback des seules instances Kermaria.
4. **Client et suite** — afficher « connecté » seulement après confirmation du moteur et de l'interface ; afficher VPN/hub/serveur observés, puis préparer connexion automatique, principal/secours, routage L3 entre hubs Windows et bridges physiques explicitement contrôlés.

HA physique, IKEv2, IPv6, WAN, bridge VLAN de production et qualification Windows Server 2025 ne sont pas déduits de cette campagne. Aucun changement de SRV-24/25, SoftEther, UCG-Fiber, VLAN, RDC-07 ou de l'hôte SRV-01 n'est autorisé par cette feuille de route.
