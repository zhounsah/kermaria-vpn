# Matrice de performance du 12 décembre 2026

**Les mesures de référence montrent une hausse de latence sous TCP P4 sans hausse du débit médian.** Le phénomène est modéré dans la fixture WireGuard noyau et nettement plus dispersé dans la référence SSTP SoftEther. Les deux fournisseurs de référence ont été rejoués dans des namespaces Linux privés. Les lignes Windows du produit installé restent dans leurs propres séries. [Matrice CSV de 157 cellules](matrice-performance-20261212.csv) · [48 fenêtres WireGuard/SSTP expurgées](references-wg-sstp-20261212.json)

## WireGuard et SSTP de référence sous charge

Trois répétitions par sens. Chaque charge mesure 5 s après 1 s omise. Les deux émetteurs initient leur propre flux. Dans chaque charge, 20 sondes ICMP partent après le premier intervalle iperf mesuré. Le lot ICMP se termine avant la réception du résultat de fin iperf. Une mesure ICMP au repos précède la série du même sens et du même passage. Les trois passages font tourner l’ordre des charges et alternent l’ordre des orientations. Le p95 ci-dessous est la médiane des trois p95, avec la plage entre passages pour P4. Les deux fixtures ont chacune rendu les 480 réponses ICMP.

| Référence et sens | TCP P1, médiane Mbit/s | TCP P4, médiane et plage Mbit/s | p95 repos / P1, ms | p95 P4, médiane et plage ms |
| --- | ---: | ---: | ---: | ---: |
| WireGuard noyau A → B | 1 354 | 1 345 [1 344–1 365] | 0,38 / 2,05 | 3,35 [3,23–3,48] |
| WireGuard noyau B → A | 1 332 | 1 232 [1 051–1 332] | 0,38 / 2,19 | 4,37 [3,87–5,55] |
| SSTP sstpc → SoftEther 4.41 | 336 | 291 [270–292] | 2,18 / 4,05 | 134 [7,28–204] |
| SSTP SoftEther 4.41 → sstpc | 715 | 701 [689–710] | 0,81 / 10,60 | 48,7 [31,4–50,9] |

- **WireGuard noyau**, MTU 1 420 des deux côtés. Le TCP P4 allonge la latence et disperse davantage le débit en B → A. La médiane P4 y est environ 7,5 % sous P1. Iperf compte zéro retransmission dans les douze fenêtres TCP. À 10 Mbit/s UDP, les deux sens n’ont aucun trou de séquence signalé. La gigue médiane est de **0,032 et 0,044 ms**. Les trois mesures de chaque sens couvrent respectivement 0,030–0,041 et 0,044–0,054 ms.
- **SSTP de référence**, PPP client à 1 350 et TAP serveur à 1 500. L’asymétrie de débit est visible en P1 et P4. Côté client vers serveur, le p95 P4 atteint 134 ms sur le passage médian et 204 ms sur le plus haut passage. Le retour P4 a compté 25, 27 et 1 034 retransmissions selon le passage. À 10 Mbit/s UDP, le débit reçu médian est de **9,918 et 10,001 Mbit/s**, sans trou signalé. La gigue médiane vaut **0,990 et 0,054 ms**, avec des plages de 0,963–3,507 et 0,035–0,072 ms.

La charge est sur le même noyau WSL2 que les pairs. Ces fenêtres établissent l’asymétrie et les différences de dispersion dans chaque fixture. Les sources de la mise en file SSTP restent à mesurer. La recette Windows SSTP devra suivre séparément le TCP intérieur, la socket TCP extérieure et le PPP. La recette WireGuardNT devra conserver le suivi des compteurs et des files du pilote et des rôles Windows. Les débits locaux ne fixent aucun seuil de recette des fournisseurs installés. [Observation WireGuardNT à préparer](../guilhem/WIREGUARD-RECETTE-NATIVE-20261212.md) · [Observation SSTP Windows à préparer](../guilhem/SSTP-RRAS-NIVEAU-4-20261212.md)

## Séries à comparer

| Série | Mesure réellement disponible | Comparaisons utilisables |
| --- | --- | --- |
| Références WireGuard noyau et SSTP SoftEther de ce lot | P1/P4, deux sens, UDP 10 Mbit/s à 1 200 octets, RTT au repos et sous charge, trois répétitions | P1/P4 au sein d’une même fixture et orientation. Gigue et dispersion par fournisseur. |
| Guilhem, Linux privé | TCP P1/P4, UDP 10 Mbit/s sur une fenêtre de 3 s par cas, ICMP avant charge. Veth, OpenVPN, SSTP, WireGuard et modes IPsec/PPP | P1/P4 et deux sens à l’intérieur du même fournisseur. Les valeurs d’UDP caractérisent l’offre de 10 Mbit/s. Une fenêtre ne donne pas une dispersion entre répétitions. |
| OpenVPN, L2TP et IKEv2 instrumentés | Fenêtres TCP P4 de 3 s, comptage des rejets aux frontières locales, variantes de charge et MSS identifiées | Les variantes comparées gardent le même fournisseur de référence. Les répétitions OpenVPN avec tampon connu concernent le fournisseur Community de référence. |
| Natif Windows Speed8 sans VPN | P1/P4, deux sens, trois passages de 15 s, UDP 2/10 et endurance P4 de 60 s | Témoin de son trajet Windows virtuel seulement. RTT avant charge au pas de 1 ms. |
| TLS L2 TAP↔TAP 1.0.71 / 1.0.23 | TCP P1, UDP 4/16 à 1 200 octets, deux émetteurs, 10 s | Plafond ordinaire du même duo. La 1.0.72 a un contrôle d’intégrité de 1 Mio sur le duo. Ce reçu de candidat ne contient pas la série de débit correspondante. |
| Npcap A1 1.0.72 / 1.0.24 r8 | TCP P1, UDP 4/16 à 1 200 octets, 60 s pour chaque sens, compteurs de pont et hub | Asymétrie du trajet A1. Les stades B et A2 sont différés après la recette L3. Le reçu MSS à 1 200 sur ce trajet reste à produire sur le banc. |
| TLS/WSS sur boucle Windows | Deux pairs de fixture, 600 trames par fenêtre, délai applicatif unidirectionnel par trame | TLS/WSS du fabric local. Le p95 n’est pas un RTT ICMP. L’échange fonctionnel CONNECT reste une preuve distincte. |
| Windows → Linux du 10 novembre | TCP P1, trois fenêtres de 15 s, pilote QEMU/KVM et passerelle Linux | Repère historique avec ses nœuds, son outil et sa durée propres. |
| Produit installé WireGuardNT, SSTP, OpenVPN et modes IPsec actuels | Réceptions, supervision et recettes à des états différents selon le fournisseur. Les mesures de ce lot viennent des références ci-dessus. | Pour former une paire de comparaison installée, relever le chemin, les exécutables, le même plan de charge et les compteurs pendant le créneau de Maxwell. |

Pour produire un ratio natif ou SoftEther avant/après, reprendre un trajet attesté avec les mêmes rôles, durées, échauffements, nombres de flux, outils et conditions. La référence Windows Speed8 et la référence SSTP SoftEther de ce document sont d’autres trajets. Aucune des deux ne complète une case manquante du comparatif Npcap A1. Le champ `series` associe des conditions. `scope` et `provider` documentent le niveau d’observation. Les cellules vides conservent les métriques indisponibles. Le CSV distingue les trous de séquence UDP, le dénominateur, le pourcentage signalé et les datagrammes de charge déduits des octets reçus lorsque la taille est fixe. [MSS et reprise A1](NPCAP-MSS.md) · [Réconciliation des compteurs UDP](IPERF-RETOUR-ET-QUOTA.md) · [OpenVPN](OPENVPN-UDP-RX.md) · [IKEv2 et PPP](IPSEC-PPP.md)

## Rejeu et provenance

Les deux prélèvements utilisent le binaire iperf3 Linux 3.20 du relevé Guilhem, SHA-256 `41862b6f29d72eef193fe947d0f0451e377ea93374b3fe96b4808c64c7f3d4f6`. Les paquets WireGuard tools 1.0.20250521 et les dépendances ont été vérifiés via le cache APT. La référence SSTP réemploie le client sstpc 1.0.20, pppd 2.5.2 et l’archive SoftEther 4.41 du relevé précédent, SHA-256 `C766F92FC664CC95EB4B78D7C041A1E26DBD20D2E714438426C7BC45B146FFD9`. La copie de la fixture SSTP a pour source le script privé `guilhem-sstp/sstp.py`, SHA-256 `D787D409D782BD8DC38886E645F741DD0C5E7B826926CDCCEE3211ADDF89558B`.

[Le collecteur de mesure](../../../../lab/protocol-performance/measure_reference_latency.py) s’appelle dans la fixture après vérification du trafic bidirectionnel. Renseigner `KVP_REF_IPERF`, `KVP_REF_IPERF_LIB`, `KVP_REF_OUTPUT` et `KVP_REF_PASSES=3`. La signature `measure(provider, a, b)` reçoit par pair la commande d’entrée dans son namespace, l’IPv4 source, la carte attendue et les descripteurs à transmettre. Pour WireGuard, le point de mesure est entre les deux handshakes vérifiés et le retrait dans `crates/kvp-wireguard/tests/native_wg_lab.py`. Pour SSTP, il est entre la preuve de session unique et sa suppression administrative. Les deux restitutions ont réussi, y compris le refus de trafic après retrait. Le runtime de test, les identités et les routes restent dans les namespaces privés.
