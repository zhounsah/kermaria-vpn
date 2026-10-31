# Répétition ciblée DATAGRAM, MTU 1280 — LAB_ONLY

La session KVD1 a d'abord été établie à MTU 1500 puis les deux TAP de contrôle du namespace ont été réglés à MTU 1280. Aucun `netem loss` n'était appliqué. Le TCP échoue de nouveau : le client rapporte 79 216 octets écrits puis `Resource temporarily unavailable`, `charge_exit=1` ; le serveur ne reçoit que 1 024 octets avant expiration. Les fichiers `*-tcp-client.txt`, `*-tcp-server.txt`, `*-netem*.txt` et `*-net-*.txt` contiennent les observations complètes. Le `server_exit=127` peut provenir du travail déjà récolté par le shell ; la ligne `Done(1)` et les octets conservés sont visibles.

Les PCAP simultanés pendant TCP ont été analysés avec `lab/linux/analyser-pcap-pmtu.py`. Sur la liaison B : 17 paquets IPv4 UDP de longueur 1 471 à 1 643 octets portent DF ; 17 messages ICMP type 3 code 4 annoncent un MTU de 1 280. La capture sur A ne contient aucun UDP supérieur à 1 280. Cela établit qu'une partie du trafic UDP sous-jacent dépasse la limite du chemin et que des messages ICMP sont émis. Les charges sont chiffrées : les captures ne prouvent ni le contenu ni l'état interne des fragments KVD1, et ne déterminent pas si le délai provient de l'adaptation PMTU de Quinn, du découpage KVD1 ou d'une autre interaction. Le profil est classé **échec**, sans choisir un transport.

Le dossier contient le lanceur exact `harness-measured.py`, identifié par `harness_sha256` dans `build.json` ; aucun secret de test n'est archivé. `cleanup.txt` confirme la suppression du namespace et l'arrêt des QEMU de cette campagne. La capture est bornée à 500 trames ou 15 secondes et peut influer sur le temps mesuré.

Reproduction après compilation documentée dans l'autre rapport :

```sh
TMPDIR=/var/tmp KVP_BENCH_MODES=datagram KVP_BENCH_PROFILES=mtu1280 KVP_BENCH_CAPTURE=1 python3 lab/linux/mesurer-transport-deux-vm.py --binary /root/kvp-p5-transport-target/debug/kvp-transport-tap-lab --charge /root/kvp-p5-charge --iso /chemin/vers/alpine-virt-3.24.3-x86_64.iso --evidence /chemin/nouveau
python3 lab/linux/analyser-pcap-pmtu.py /chemin/nouveau/datagram-mtu1280-tcp-a.pcap /chemin/nouveau/datagram-mtu1280-tcp-b.pcap
```
