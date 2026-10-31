# Phase 4 — preuve LAB_ONLY sur deux VM Linux

Le 31 octobre 2026, le moteur intégré du commit `3b632998dc1b0396accbcbf7987a52759b8a6895` a été compilé en deux binaires Linux `static-pie`. Deux processus QEMU/KVM Alpine 3.24.3 ont démarré avec des noyaux distincts, une NIC de contrôle chacun et un TAP Kermaria dans chaque invité. Le serveur résidait dans un namespace WSL séparé sans route par défaut ni interface physique. Le partage FAT des invités était en lecture seule. La [topologie](host-topology.txt), les [processus QEMU](vm-processes.txt), les [noyaux A](kernel-a.txt) et [B](kernel-b.txt), ainsi que les empreintes dans [build.json](build.json) documentent cette exécution.

La politique Ed25519 **v2** générée pour l'essai liait les certificats à `org-lab/l2`, aux ports 1 et 2, aux MAC et aux ACL réciproques ; le serveur utilisait un journal anti-rejeu local neuf. Les clefs privées et le journal ont été créés hors dépôt pour la durée du test, puis les répertoires temporaires propres à cette exécution ont été retirés. Une connexion avec le certificat A vers `org-other/l2` est [refusée](denied-vm.txt) avant création d'un TAP.

| Vérification | Résultat et preuve |
|---|---|
| VM A → VM B | [ping A](ping-a.txt) : 3/3, 0 % de perte ; voisin ARP dans [neigh-a.txt](neigh-a.txt). |
| VM B → VM A | [ping B](ping-b.txt) : 3/3, 0 % de perte ; voisin ARP dans [neigh-b.txt](neigh-b.txt). |
| TAP des invités | [Interfaces A](interface-a.txt) et [B](interface-b.txt) montées ; [PCAP A](tap-a.pcap) et [B](tap-b.pcap) : chacun 2 requêtes ARP, 2 réponses ARP, 6 observations Echo request et 6 Echo reply. AF_PACKET voit les deux directions et peut compter plusieurs observations d'un même ping. |
| Contrôle chiffré | [PCAP contrôle A](quic-a.pcap) : 50 datagrammes UDP QUIC ; [B](quic-b.pcap) : 51. Le service et les TAP utilisaient les **QUIC Streams** actuels. |
| Isolation du plan de contrôle | [A vers B](control-isolation-a.txt) et [B vers A](control-isolation-b.txt) : `Network unreachable`, sortie 1 ; les deux invités ne disposent d'aucune route de contrôle directe. |
| Analyse | [validation.json](validation.json) : `two_qemu_vms=true`, pings bidirectionnels, ARP/ICMP/QUIC et refus inter-organisation ; généré par `analyser-preuves-vm.py`. |

La reproduction passe par [executer-labo-deux-vm.py](../../linux/executer-labo-deux-vm.py), avec binaires statiques et ISO Alpine vérifiée par SHA-256. Le script refuse une preuve déjà validée, n'ouvre aucun bridge, et termine ses VM et son namespace à la fin. Le [contrôle final](post-cleanup.txt) indique `namespace_absent=True` et `qemu_remaining=0`. Cet essai complet suit un premier essai réussi qui ne consignait pas encore les deux refus de route de contrôle.

Ce résultat revalide le **L2 Linux sur deux VM** après intégration de la politique v2. Il ne teste pas DATAGRAM entre VM, la reprise après perte WAN, la révision de politique pendant ce trafic, Windows, un bridge physique, le L3 continu, une installation autonome ou la production. Les tests de changement/révocation de politique sont des tests multiprocessus Linux séparés.
