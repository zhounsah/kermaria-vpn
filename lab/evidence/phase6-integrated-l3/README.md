# Phase 6 — non-régression du routage L3 intégré

Campagne LAB_ONLY exécutée avec les **mêmes binaires intégrés** que l'essai L2, identifiés dans [build.json](build.json). Deux VM QEMU Alpine indépendantes utilisent les hubs `l2-a` et `l2-b`, les sous-réseaux `192.0.2.0/24` et `192.0.3.0/24`, et les passerelles virtuelles déclarées par la politique Ed25519 v2. Les routes des invités sont conservées pour [A](route-a.txt) et [B](route-b.txt). Aucun bridge physique n'est configuré.

Les [pings A→B](ping-a.txt) et [B→A](ping-b.txt) réussissent **3/3 dans chaque sens** avec TTL `63`. Les [voisins ARP A](neigh-a.txt) et [B](neigh-b.txt) sont les MAC des passerelles. Les captures [TAP A](tap-a.pcap) et [B](tap-b.pcap) prouvent la MAC du routeur et le TTL décrémenté ; [QUIC A](quic-a.pcap) et [B](quic-b.pcap) montrent le transport de contrôle. Le [résultat analysé](validation.json) porte `routed=true` et distingue ce chemin du seul L2.

Le [refus inter-organisation](denied-vm.txt), l'[isolation des clés invitées](shares-isolation.txt), la [topologie sans route par défaut](host-topology.txt) et le [contrôle après arrêt](post-cleanup.txt) complètent la preuve. Les tests Rust couvrent séparément les refus ARP, ACL, TTL et MTU. Cette campagne ne qualifie ni IPv6, ni Windows, ni un réseau de production.
