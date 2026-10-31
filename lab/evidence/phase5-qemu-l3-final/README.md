# Preuve L3 entre deux VM QEMU — LAB_ONLY

Cette campagne a été exécutée avec deux VM Alpine Linux distinctes et le serveur Kermaria du commit `03c9591b137310094923d28ec7657b67f741532f` (empreintes exactes dans [build.json](build.json)). Elle précède l'intégration des autres chantiers de phase 5 ; elle ne démontre pas le comportement du commit intégré ultérieur.

La VM A utilise `192.0.2.2/24` et la passerelle virtuelle `192.0.2.1` sur le hub `l2-a`. La VM B utilise `192.0.3.2/24` et la passerelle virtuelle `192.0.3.1` sur `l2-b`. La politique de test signée autorise ces interfaces et les deux directions ; aucun bridge physique n'est configuré. Les routes sont archivées pour [A](route-a.txt) et [B](route-b.txt).

- [Pings A→B](ping-a.txt) et [B→A](ping-b.txt) : 3/3 reçus, sans perte. Chaque réponse affiche `ttl=63`.
- [Tables ARP A](neigh-a.txt) et [B](neigh-b.txt) : les voisins sont les MAC des passerelles de chaque hub. [PCAP TAP A](tap-a.pcap) et [B](tap-b.pcap) : ARP et ICMP ; l'analyseur vérifie MAC source du routeur et TTL décrémenté à 63 sur chaque TAP.
- [Captures de contrôle A](quic-a.pcap) et [B](quic-b.pcap) : trafic UDP du transport QUIC. Le [résultat analysé](validation.json) enregistre les comptes et le refus d'une autre organisation ; le [refus détaillé](denied-vm.txt) confirme qu'aucun TAP n'a été créé.
- [Partages](shares-isolation.txt) : chaque invité ne reçoit que la CA publique, son propre certificat et sa propre clé cliente de test, le client TAP et l'outil de capture. Les clés du serveur et du journal ne sont pas dans les partages.
- [Topologie hôte](host-topology.txt) et [processus QEMU](vm-processes.txt) archivés ; [nettoyage](post-cleanup.txt) : namespace absent et aucun QEMU de la campagne restant.

Cette preuve porte sur le routage IPv4 autorisé entre les deux sous-réseaux déclarés. Les tests de refus ARP non sollicité/usurpé, de quotas, d'ACL, de TTL et de MTU sont des tests Rust séparés. Elle ne valide ni IPv6, routage indirect, bridge physique, haute disponibilité, Windows, performance ou sécurité pour la production.
