# SSL P4 · IPv6, gardes L2 et taille trunk · 10 décembre 2026

## Portée effectivement prévue

| Parcours | Contrat relu | Frontière de preuve |
| --- | --- | --- |
| L2 SSL avec TAP | Transport de trames Ethernet IPv4/IPv6, ARP, diffusion et multicast dans le hub/VLAN admis. Le réseau raccordé fournit ses services IP. Le suivi de bail du client gère le DHCP **IPv4** et son nettoyage. | Doubles TAP et vrai TLS loopback sur trames synthétiques. Attribution IPv6 Windows, SLAAC et DHCPv6 sur le pilote natif restent à mesurer. |
| L3 SSL avec Wintun | Paire unicast IPv4 configurée et signée, codec Ethernet IPv4 et contrôles de routes IPv4. L’IPv6 L3 relève de la capacité validée. | Le codec refuse IPv6 en émission et le récepteur actif filtre cette trame avant l’écriture Wintun simulée. La trame IPv4 suivante passe. |

Les exigences NET-01/NET-02 et la description Réseau et VLAN prévoient le trunk 802.1Q explicitement sélectionné dans la politique signée. Les accès clients restent access. [Exigences](../../context/REQUIREMENTS.md) · [Critères](../../context/ACCEPTANCE_TESTS.md) · [Contrat administratif](../../REFONTE_ADMINISTRATION_COMMERCIALE.md)

## Frontière RA/DHCPv6

Le fabric créé par le serveur laisse `block_router_advertisement` et `block_dhcp_server` désactivés sur les ports que construit la politique. Ces contrôles sont opt-in dans le switch. La politique de pont existante ne les expose pas. Les ACL IP signées, les liaisons et les VLAN se contrôlent sur les deux origines, pont physique et session TLS.

La fixture `ipv6_p4_signed_bridge_and_opt_in_guards` appelle le vrai dispatcher avec une session L2 admise, un trunk signé et des files client/pont. Elle transmet ND et Solicit DHCPv6 du client vers le LAN, puis RA et Reply DHCPv6 du LAN vers le client. L’ACL IPv6 de la fixture écarte une origine hors périmètre. Avec les deux gardes explicitement activés sur le **seul port client de la fixture**, les annonces serveur de ce port sont refusées. ND, Solicit et le trafic venant du LAN restent autorisés. Ce test local distingue le comportement du garde du raccordement commercial. Activer ces contrôles dans une politique déployée reste une décision d’administration, notamment parce que le drapeau DHCP existant touche également IPv4.

## Écart trunk confirmé puis corrigé

Avant correction, la file egress du dispatcher produisait 1 518 octets à partir d’une trame access de 1 514 octets sur un VLAN de trunk signé. Le parseur du fabric acceptait aussi la trame taggée complète à l’ingress. Le garde de longueur de la capture Npcap la rejetait à 1 514 octets. [Fixture avant correction](rust-ipv6-trunk-before.txt)

La capture garde 1 514 octets en access. Pour un port trunk issu de la politique signée, elle borne la lecture à 1 518 octets, exige que longueur capturée et longueur indiquée soient égales et utilise le parseur existant pour vérifier le tag 802.1Q unique avant toute copie supplémentaire. Le produit applique ensuite le VLAN signé, l’ACL et les gardes d’admission et de génération avant mise en file. Le diagnostic P0 reste borné à un événement par capture ouverte. Le correctif n’ajoute ni mode ni option implicite.

Les fixtures valident la trame unique taggée de 1 518 octets en trunk, la limite access, les refus des captures tronquées, des non-taggées hors MTU, du double tag, des grandes indications Npcap et du VLAN hors liste. En trunk sans VLAN natif signé, l’ingress sans tag est refusé. L’egress est observé jusqu’à la file du pont. La réception depuis une capture Npcap et l’injection matérielles restent à qualifier. [Tests Rust après correction](rust-ipv6-trunk-after.txt) · [Régression P0](rust-bridge-capture-regression.txt)

## Reproductibilité et limites

- Rust Windows GNU, fixtures serveur à partir de `82b632cc`. `cargo test --locked --offline -p kvp-server --lib --test ssl_tls_fabric ipv6_p4` donne 3 PASS, dont un vrai TLS/TCP sur loopback. `cargo test --locked --offline -p kvp-server --lib ethernet_bridge::capture_tests` donne 2 PASS, dont la fixture trunk commune.
- `.NET 10`, `L3ActiveTransport.Tests` passe après avoir réaligné une assertion ancienne sur les trois vérifications du chemin RX, dont la seconde vérification avant l’écriture IPv4. Aucun changement de code Wintun. [Journal Wintun](wintun-active-fixtures.txt)
- `Kermaria.Agent.Tests -- --tap-quic` donne 21 contrôles PASS sur doubles en mémoire, dont IPv6 multicast inchangé dans les deux sens et arrêt du transfert après fermeture de la session. Ce nom historique de fixture n’ouvre aucune connexion QUIC ni carte TAP. [Journal TAP](tap-bound-ethernet-fixtures.txt)
- Le patch s’applique à `main` au relevé `5eb254a5`. Les WIP de la branche SSL sont hors patch. Aucune VM, capture physique, signature ou publication engagée. [Patch isolé](ssl-ipv6-trunk-and-fixtures.patch) · [Reçu du patch](patch-receipt.json)

## Intégration sur main

Le superviseur a intégré le correctif et les fixtures dans `737b10ec`. Son relevé du 10 décembre confirme 81 PASS sur la bibliothèque, 10 PASS TLS exécutés et un scénario d’endurance ignoré dans cette exécution, déjà joué à part. Les 21 contrôles TAP et la suite `L3ActiveTransport` passent aussi sur main. Six blobs correspondent exactement aux sources relues ici. Le fichier TLS contient en plus la fixture d’endurance déjà présente sur main avant l’intégration. Le contrôle inverse du patch confirme la présence de ses hunks. Les journaux de ce dossier conservent les essais isolés avant/après, dont le constat d’origine sur la limite Npcap. La qualification de la capture et de l’injection Npcap sur carte physique reste une recette LAB distincte. [Reçu du rapprochement](main-integration-receipt.json)
