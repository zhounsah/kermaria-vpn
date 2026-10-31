# Preuve LAB_ONLY — deux VM Linux distinctes via Kermaria VPN

**31 octobre 2026. Résultat : ARP réel et ping IPv4 bidirectionnel entre deux VM Alpine Linux via leurs interfaces TAP Kermaria et le serveur QUIC.** Cette preuve concerne Linux en laboratoire isolé. Elle ne valide pas le pilote Windows, un bridge physique, un réseau WAN ni la production.

## Topologie réellement utilisée

- Hôte de laboratoire : Ubuntu 26.04 sous WSL2, QEMU/KVM `10.2.1`. Deux processus QEMU distincts, `KVP-LAB-A` et `KVP-LAB-B`, démarrent chacun Alpine Linux `3.24.3` depuis une ISO en lecture seule. Les [processus enregistrés](vm-processes.txt) et les fichiers [noyau A](kernel-a.txt) / [noyau B](kernel-b.txt) distinguent les invités du test antérieur à namespaces.
- Les deux QEMU et le serveur Kermaria se trouvent dans le namespace hôte `kvpvmhost` qui ne possède que `lo`, `kvpctlA` et `kvpctlB`. [Sa capture de topologie](host-topology.txt) montre deux sous-réseaux de contrôle privés `198.18.0.0/30` et `198.18.0.4/30`, **aucune interface physique et aucune route par défaut**. Les deux VM n'ont pas de route directe l'une vers l'autre sur ce plan de contrôle.
- VM A : NIC de contrôle `198.18.0.2/30` ; TAP `kvplaba` `192.0.2.1/24`, MAC `02:00:00:00:00:01`. VM B : contrôle `198.18.0.6/30` ; TAP `kvplabb` `192.0.2.2/24`, MAC `02:00:00:00:00:02`. Les [interfaces A](interface-a.txt) et [B](interface-b.txt) proviennent des invités.
- Serveur QUIC lié à `198.18.0.1:44555`, pair IP autorisé exact `.2` ou `.6`, certificats mTLS éphémères, politique Ed25519 signée liant l'organisation `org-lab`, le hub `l2`, les deux ports et MAC, ACL dans les deux sens. Aucun bridge vers HOME.BZH, VLAN physique, SoftEther ou interface de production.

L'ISO Alpine officielle a été téléchargée et comparée à son fichier SHA-256 : `cdc1bc0efc64d8d611bf3733f54868172a545888dfd726f518bf279bcb0ff1af`. Binaires Linux statiques employés pour cette campagne : serveur SHA-256 `87661794f03e57a4216fd22233f02068d698d91bd46ec790dfa830cea0a9966a`, client TAP SHA-256 `cf19889a9835a9bdf7e7ee98dcb35da3d981d3b725c8899b456dc871facf6143`. Ils ont été compilés depuis une copie temporaire du workspace avec Rust 1.88 et cible `x86_64-unknown-linux-musl` ; cette campagne précède l'ajout ultérieur du keepalive QUIC, sans changement du format des trames ou du switch.

## Résultats capturés

| Vérification | Preuve |
|---|---|
| VM A → VM B | [ping-a.txt](ping-a.txt) : **3 paquets émis, 3 reçus**, 0 % de perte ; voisin `192.0.2.2 → 02:00:00:00:00:02` dans [neigh-a.txt](neigh-a.txt). |
| VM B → VM A | [ping-b.txt](ping-b.txt) : **3 paquets émis, 3 reçus**, 0 % de perte ; voisin `192.0.2.1 → 02:00:00:00:00:01` dans [neigh-b.txt](neigh-b.txt). |
| TAP des invités | [tap-a.pcap](tap-a.pcap) et [tap-b.pcap](tap-b.pcap) : chacun contient 2 requêtes ARP, 2 réponses ARP, 6 observations de requête ICMP Echo et 6 de réponse. AF_PACKET peut voir les deux directions et des doublons ; les comptes PCAP ne sont pas des nombres de pings distincts. |
| Transport de contrôle | [quic-a.pcap](quic-a.pcap) et [quic-b.pcap](quic-b.pcap) : 26 datagrammes UDP chacun sur le port Kermaria `44555`. Des ARP de résolution du **réseau de contrôle** existent aussi dans ces PCAP ; ils ne sont pas les ARP du TAP. |
| Isolation d'organisation | [denied-vm.txt](denied-vm.txt) : avec le certificat de A, la demande `org-other/l2` échoue (`exit=1`) et aucun TAP `kvplabdeny` n'est créé. |
| Analyse hors ligne | `python lab/linux/analyser-preuves-vm.py lab/evidence/phase3-qemu-two-vms` produit [validation.json](validation.json) et réussit. |

Les captures et les sorties de `ping` proviennent des piles réseau des **deux invités**, pas d'un générateur de trames du test Rust. Le serveur et le client TAP transportent les trames sur QUIC/TLS 1.3 ; la capture de contrôle confirme le trafic UDP entre les VM et le serveur, tandis que les PCAP des TAP montrent ARP et ICMP. Ces observations réunies constituent la preuve L2 demandée pour ce laboratoire.

## Arrêt et limites

Les deux VM ont été arrêtées proprement, le serveur et le serveur de transfert de fichiers de laboratoire arrêtés. Le namespace `kvpvmhost` et ses TAP de contrôle ont disparu après l'arrêt WSL ; une vérification ultérieure ne listait plus de namespace ni de processus QEMU. Aucun pilote Windows n'a été installé. Les certificats privés générés pour ce test se trouvent uniquement dans des dossiers temporaires hors dépôt ; leur effacement automatique a été refusé par le contrôle d'approbation et reste à effectuer manuellement (voir le rapport final).

L'essai ne mesure pas des pertes WAN, le débit ou un MTU de chemin contraint. Les clients de cette campagne se sont déconnectés après une longue période d'inactivité ; un keepalive QUIC et un test de 35 secondes ont été ajoutés ensuite. Le serveur utilise encore sa politique signée v1 sans expiration ni stockage anti-rejeu durable. Le résultat Linux n'implique aucune compatibilité NDIS/Windows.
