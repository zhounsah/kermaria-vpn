# Phase 10 - Premier tunnel Ethernet entre Windows
Statut: PLANIFI├ëE et non autoris├®e ├á charger un pilote.
Pr├®requis: phase 9, WDK r├®el, paquet v├®rifi├® et signature acceptable, deux VM Windows de test distinctes, approbation dÔÇÖinstallation explicite et rollback document├®.

## Objectifs
- Deux cartes Ethernet Kermaria virtuelles Windows, GUID et MAC distincts, visibles avec Get-NetAdapter.
- Service Windows s├®curis├® reli├® au pilote puis au transport QUIC Streams et au Virtual Hub L2.
- ARP de la pile OS, ping IPv4 A vers B et B vers A (au moins 3/3), puis TCP et UDP bidirectionnels.
- Contre-tests inter-organisation, MAC forg├®e, r├®vocation et panne/reconnexion.

## Isolation obligatoire
- VM de compilation sans installation pilote. Deux VM de test d├®di├®es sur vSwitch Private, non jointes au domaine.
- Aucune liaison aux VLAN physiques, au r├®seau HOME.BZH ou ├á SoftEther.
- Aucun contournement Secure Boot, HVCI ou de la signature Windows.

## Lot 10A - Miniport r├®el
- Impl├®menter et tester init/pause/restart/halt, TX/RX NBL, OID, annulation s├®lective, files born├®es, suppression PnP.
- Valider le pilote avec les outils officiels MSVC/WDK et la signature requise.
- Avant installation en VM, enregistrer identifiants de p├®riph├®riques, checkpoints et plan de retrait des seules instances Kermaria.

## Lot 10B - Agent, transport et permissions
- Relier le service Windows au pilote via une API versionn├®e avec DACL/ACL de p├®riph├®rique et longueurs born├®es.
- Lier chaque session ├á certificat, organisation, hub, port et MAC c├┤t├® serveur.
- Les op├®rations administratives sensibles exigent RBAC, audit, anti-rejeu et confirmation moteur.

## Lot 10C - Recette
- Captures ARP/ICMP/QUIC, Get-NetAdapter, routes, OS/build, identifiants et SHA-256 ; ping 3/3 bidirectionnel.
- Tests de saturation, arr├¬t/r├®installation, plusieurs instances, s├®paration inter-organisations et rollback.
- Apr├¿s la preuve L2, test de routage L3 IPv4 entre deux hubs sous Windows.
- Garder HA physique, IKEv2, IPv6, WAN, compatibilit├® Server 2025 et bridgage VLAN hors preuve tant que non test├®s.

## Arr├¬ts obligatoires
- Pas de signature acceptable, pas de VM de test isol├®e ou pas dÔÇÖautorisation distincte : STOP installation.
- Aucune mutation du LAN, de SRV-24/25, dÔÇÖun vSwitch de production ou des postes actifs.
- Livrer preuves exactes, non-r├®gression et statut test/prototype/non d├®velopp├®.
