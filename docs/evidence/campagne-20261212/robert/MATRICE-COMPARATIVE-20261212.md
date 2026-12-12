# Matrice de performance du 12 décembre 2026

Pour la recette du lundi 14, le trajet **TLS/TCP L3 direct, routes signées seules**, est éprouvé sur serveur 1.0.75 et client Wintun 1.0.27 pour l’intégrité et la restitution. Le serveur classique 1.0.76 fournit en plus un A/B/A natif du budget signé à 16 Mbit/s UDP offerts. Le TCP à un flux a sa série de référence sur 1.0.74 et 1.0.26. La cellule **TLS/TCP L2 Npcap/DHCP** sur 1.0.73/1.0.25 exerce le pont et présente une asymétrie TCP persistante. [Matrice CSV de 191 cellules](matrice-performance-20261212.csv)

## Windows installé, mesures natives de Maxwell

Chaque valeur ci-dessous vient d’une fenêtre par sens et charge, 60 s nominales après 1 s omise. Chaque émetteur initie sa mesure TCP à un flux. Les charges UDP utilisent 1 200 octets. Les valeurs sont des débits utiles au récepteur.

### TLS/TCP L2 Npcap, serveur 1.0.73 et TAP 1.0.25

| Orientation, étape et révision | TCP (Mbit/s) | UDP 4 offert (Mbit/s · pertes) | UDP 16 offert (Mbit/s · pertes) |
| --- | ---: | ---: | ---: |
| LAN → TAP, A1G ordinaire r10 | 1,048 | 4,000 · 0 % | 9,519 · 40,123 % |
| LAN → TAP, B1G quota pont r11 | 1,031 | 4,000 · 0 % | 16,000 · 0 % |
| LAN → TAP, A2G ordinaire rétabli r14 | 1,048 | 4,000 · 0 % | 9,481 · 40,757 % |
| TAP → LAN, A1G ordinaire r10 | 10,508 | 3,999 · 0 % | 9,385 · 40,702 % |
| TAP → LAN, B2G quota sujet r13 | 19,915 | 3,999 · 0 % | 15,997 · 0 % |
| TAP → LAN, A2G ordinaire rétabli r14 | 10,502 | 4,000 · 0 % | 9,548 · 39,671 % |

En LAN → TAP, le seul opt-in signé du pont ramène les refus d’entrée de quota à zéro et résorbe les pertes UDP à 16 Mbit/s. Le TCP reste autour de 1,05 Mbit/s et la série enregistre 980 à 992 captures hors taille. En TAP → LAN, le seul opt-in signé du sujet résorbe les pertes UDP et porte le TCP à 19,915 Mbit/s. Chaque série confirme la stabilité de la session sur sa fenêtre. Les deltas de pont et de hub couvrent les trois charges de leur série. Le retour aux deux réglages ordinaires est attesté en r14, puis OFF laisse zéro socket extérieure. Le LAN Hyper-V couvre la cellule Access virtuelle. La mesure physique du trunk 802.1Q et un témoin SoftEther apparié restent à qualifier. [Reçu Windows et compteurs](../maxwell/p0-modes/npcap-1073-quota-comparison.json)

Les deltas de la **file de sortie du pont** en LAN → TAP donnent zéro refus de file pleine ou fermée en r10 et r11. En TAP → LAN, ils donnent **262 pleines et 0 fermée** en r10, puis **12 pleines et 0 fermée** en r13. Les trois charges de chaque série partagent le même delta. Il reste impossible d’attribuer ces refus à TCP ou à une fenêtre UDP précise. En r13, les 772 refus du quota d’entrée du pont appartiennent à une autre frontière. Les files de session ne figurent pas dans ces relevés. Sources brutes de campagne `npcap-1073-A1G-summary-r10.jsonl`, `npcap-1073-B1G-summary-r11.jsonl` et `npcap-1073-B2G-summary-r13.jsonl`. [Frontières Npcap](../frank/PONT-NPCAP-A1-CAPTURE.md)

### TLS/TCP L3 direct, serveur 1.0.74, Wintun 1.0.26 et TAP 1.0.25

| Orientation | TCP (Mbit/s) | UDP 4 offert (Mbit/s · pertes) | UDP 16 offert (Mbit/s · pertes) | RTT ICMP avant charge, médiane / p95 |
| --- | ---: | ---: | ---: | ---: |
| TAP → Wintun | 10,860 | 3,999 · 0,012 % | 9,534 · 40,394 % | 1 / 3 ms |
| Wintun → TAP | 10,470 | 3,996 · 0,092 % | 9,512 · 40,000 % | 1 / 2 ms |

La r5 accorde une route /32 seule entre deux hubs, au réglage ordinaire. Les deux sens comptent huit réponses ICMP et une MTU de 1 500. La portée du RTT est l’avant-charge et les deux p95 sont calculés sur huit échos chacun. Les six mesures établissent le débit du trajet routé de recette et montrent un plateau UDP proche de 9,5 Mbit/s à l’offre de 16. Les reçus WSS direct et CONNECT prouvent le transit par échange de 1 Mio SHA-256 dans chaque sens, avec OFF et restitution. Le fournisseur Windows testé refuse le DNS signé avant mutation faute de retrait conditionnel sûr. [Charge L3 r5](../maxwell/p0-modes/wintun-long-r5.json) · [WSS direct](../maxwell/p0-modes/wintun-wss-direct.json) · [WSS via CONNECT](../maxwell/p0-modes/wintun-wss-connect.json) · [TLS/TCP via CONNECT](../maxwell/p0-modes/wintun-tls-connect.json) · [Refus DNS](../maxwell/p0-modes/wintun-dns-refusal-1074-1026.json)

### TLS/TCP L3 direct, serveur 1.0.75, Wintun 1.0.27 et TAP 1.0.25

Le rejeu r5 sur les MSI signés reçoit **1 Mio par sens** avec empreintes SHA-256 concordantes, refuse le transit hors /32 et restitue l’adresse, la route et le socket Wintun après OFF. Le TAP a nécessité la remise en service du diffuseur CRL de la fixture puis l’approbation du profil de la révision courante. Les deux tentatives UDP se sont arrêtées avant échantillonnage, d’abord sur le booléen `True`, puis sur un lanceur dépourvu de `UdpOnly`. Le 1.0.75 fournit ici une preuve d’intégrité et de restitution. La série UDP appariée relève du même serveur 1.0.76 sur ses trois étapes de politique. [Reçu Windows 1.0.75](../maxwell/p0-modes/wintun-1075-1027-native.json)

### TLS/TCP L3 direct, budget routé sur serveur classique 1.0.76 et Wintun 1.0.27

Même serveur `bb7c5f2c`, même client Wintun 1.0.27 et même pair TAP 1.0.25. A1 utilise la politique ordinaire r5. B applique en r6 **2 000 trames/s par sens** à la seule paire /32. A2 exerce l’ordinaire après retrait de l’annotation en r7. Les six réceptions correspondent à des datagrammes UDP de 1 200 octets, un émetteur par sens et 60 s nominales après une seconde omise. Les deux invités relisent le même SHA du lanceur `0DA451C7…C50B16` et le paramètre `UdpOnly` avant la mesure.

| Étape | Sens | Émis (Mbit/s) | Reçu (Mbit/s) | Pertes rapportées | Gigue (ms) |
| --- | --- | ---: | ---: | ---: | ---: |
| A1 r5 | TAP → Wintun | 15,996 | 9,534 | 40,413 % | 0,108 |
| A1 r5 | Wintun → TAP | 16,000 | 9,554 | 40,584 % | 0,037 |
| B r6 | TAP → Wintun | 16,000 | 16,000 | 0,003 % | 0,054 |
| B r6 | Wintun → TAP | 15,997 | 15,927 | 0,461 % | 0,087 |
| A2 r7 | TAP → Wintun | 15,999 | 9,520 | 40,486 % | 0,059 |
| A2 r7 | Wintun → TAP | 15,997 | 9,549 | 39,757 % | 0,120 |

Le gain B par rapport à A1 est de **6,466 Mbit/s** en TAP → Wintun et **6,373 Mbit/s** en Wintun → TAP. Le retour après retrait est à moins de 0,015 Mbit/s du débit A1 dans les deux sens. La publication r6 puis le retrait r7 gardent le PID moteur, le socket et la génération du TAP. Le Wintun est réadmis sur chaque révision. Après A2, son OFF rend Idle avec zéro adresse, route de fixture ou socket extérieure et aucun journal DNS protégé. Le CSV reprend les pertes rapportées et les champs iperf `lostPackets` et `packets` des reçus bruts attestés par empreinte. Le nombre de datagrammes de charge livrés provient séparément des octets reçus.

Sur A1, les deltas de refus de quota des hubs sont de 40 312 côté Wintun et 40 394 côté TAP. Sur B, les deux deltas sont à zéro. La relecture différée d’A2, sur le même PID, la même r7 et les mêmes deux sockets, donne 40 660 côté Wintun et 40 458 côté TAP. Ces compteurs de phase englobent les deux fenêtres et leur préparation. Le reçu B ne mesure pas les files des ports de destination. Les pertes résiduelles de B restent sans attribution à une file. La série qualifie **l’UDP offert à 16 Mbit/s** de cette cellule Windows et ne fournit aucune mesure TCP soutenue supplémentaire. [Reçu A/B/A](../maxwell/p0-modes/wintun-routed-budget-1076-aba.json)

**Lecture des pertes résiduelles de B.** Wintun → TAP déclare 461 trous sur une étendue de 100 003 datagrammes. Le bilan `(100 003 − 461) × 1 200` correspond exactement aux 119 450 400 octets reçus, soit 553 200 octets de charge manquants dans ce bilan. Dans l’autre sens, les 3 trous correspondent à 3 600 octets sur la même base. Le CPU moyen relevé pour iperf côté émetteur/récepteur est de 2,021 / 2,023 % dans le premier sens et de 1,513 / 1,665 % dans l’autre. Ce relevé porte sur iperf. Les intervalles TX/RX, le CPU du moteur et les deltas par file de destination manquent pour localiser les trous. Le switch compte une livraison avant sa mise en file. Les deux hubs ont zéro refus de quota et zéro `dropped` sur l’encadrement de B. Les cinq événements de file pleine observés précédemment sur un transfert d’intégrité 1.0.75 appartiennent à une autre fenêtre. [Reçu A/B/A](../maxwell/p0-modes/wintun-routed-budget-1076-aba.json) · [Contrôle 1.0.75](../maxwell/p0-modes/wintun-1075-1027-native.json)

### RTT Windows avant charge

| Trajet | Sens | Réponses | p50 / p95 |
| --- | --- | ---: | --- |
| TLS/TCP L2 TAP↔TAP 1.0.71 / 1.0.23 | A → B | 20/20 | 1 / 3 ms |
| TLS/TCP L2 TAP↔TAP 1.0.71 / 1.0.23 | B → A | 20/20 | 1 / 4 ms |
| TLS/TCP L3 1.0.74 / Wintun 1.0.26 | TAP → Wintun | 8/8 | 1 / 3 ms |
| TLS/TCP L3 1.0.74 / Wintun 1.0.26 | Wintun → TAP | 8/8 | 1 / 2 ms |
| Speed8 sans tunnel | B → A | 20/20 | p50 et p95 sous 1 ms |

Les deux lignes TAP↔TAP sont recalculées sur les RTT individuels. Le p50 est la médiane des réponses et le p95 prend le 19ᵉ rang sur 20. Les deux lignes Wintun reprennent les quantiles attestés en r5. Chacune correspond à un seul train d’échos avant les trois charges. Le CSV les compte donc une fois par sens. Sur Speed8, 19 réponses sur 20 sont sous la résolution de 1 ms et le zéro exporté est un codage du harnais. Les colonnes numériques de percentile restent vides sur cette ligne. Les adresses de mesure, l’interface et le préfixe du témoin Speed8 diffèrent du trajet TAP. [RTT individuels TAP↔TAP](tap-1071-rtt-avant-charge.json) · [Wintun r5](../maxwell/p0-modes/wintun-long-r5.json) · [Speed8](../maxwell/native-speed8.json)

## WireGuard et SSTP de référence sous charge

Les références locales montrent une hausse de latence sous TCP P4 sans hausse du débit médian. L’écart est modéré pour WireGuard noyau et plus dispersé pour SSTP SoftEther. Les deux fournisseurs de référence ont été rejoués dans des namespaces Linux privés. [48 fenêtres WireGuard/SSTP expurgées](references-wg-sstp-20261212.json)

Trois répétitions par sens. Chaque charge mesure 5 s après 1 s omise. Les deux émetteurs initient leur propre flux. Dans chaque charge, 20 sondes ICMP partent après le premier intervalle iperf mesuré. Le lot ICMP se termine avant la réception du résultat de fin iperf. Une mesure ICMP au repos précède la série du même sens et du même passage. Les trois passages font tourner l’ordre des charges et alternent l’ordre des orientations. Le p95 ci-dessous est la médiane des trois p95 calculés chacun sur 20 réponses, avec la plage entre passages pour P4. Les deux fixtures ont chacune rendu les 480 réponses ICMP.

Sur le trajet apparié WireGuard noyau A → B sous TCP P1, le reçu conserve les couples p50 / p95 **1,745 / 2,26 ms**, **1,630 / 1,94 ms** et **1,685 / 2,05 ms**, sur 20 réponses par passage. Les statistiques agrégées du CSV sont les médianes de ces trois quantiles. Un calcul groupé sur les 60 réponses demanderait les RTT individuels. Les séries Windows existantes donnent des RTT avant charge et des gigues UDP. Un classement de la latence sous charge entre protocoles sur Windows demande des cellules appariées avec échos individuels pendant chaque charge.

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
| Npcap A1 1.0.72 / 1.0.24 r8 | TCP P1, UDP 4/16 à 1 200 octets, 60 s pour chaque sens, compteurs de pont et hub | Asymétrie du trajet initial. Référence historique antérieure à la série appariée 1.0.73 / 1.0.25. |
| Npcap 1.0.73 / 1.0.25, A1G/B1G ou B2G/A2G | 18 fenêtres de 60 s et compteurs par série, un quota signé à la fois, puis restitution | Comparer les étapes dans le même sens. Chacune a trois charges. |
| TLS/TCP L3 direct 1.0.74 / 1.0.26, pair TAP 1.0.25 | Six fenêtres de 60 s et huit échos au repos par sens, route /32 seule | Débits par sens et par charge au réglage ordinaire. WSS et CONNECT ont des reçus d’intégrité séparés. |
| TLS/TCP L3 direct 1.0.76 / 1.0.27, pair TAP 1.0.25 | Six fenêtres UDP à 16 Mbit/s, A1 r5 / B r6 / A2 r7 sur le même moteur | Comparer les révisions d’un même sens. Les p95 au repos et le débit TCP des séries antérieures gardent leur portée. |
| TLS/WSS sur boucle Windows | Deux pairs de fixture, 600 trames par fenêtre, délai applicatif unidirectionnel par trame | TLS/WSS du fabric local. Le p95 n’est pas un RTT ICMP. L’échange fonctionnel CONNECT reste une preuve distincte. |
| Windows → Linux du 10 novembre | TCP P1, trois fenêtres de 15 s, pilote QEMU/KVM et passerelle Linux | Repère historique avec ses nœuds, son outil et sa durée propres. |
| Produit installé WireGuardNT, SSTP, OpenVPN et modes IPsec actuels | Réceptions, supervision et recettes à des états différents selon le fournisseur. Les mesures de ce lot viennent des références ci-dessus. | Pour former une paire de comparaison installée, relever le chemin, les exécutables, le même plan de charge et les compteurs pendant le créneau de Maxwell. |

Pour produire un ratio natif ou SoftEther avant/après, reprendre un trajet attesté avec les mêmes rôles, durées, échauffements, nombres de flux, outils et conditions. La référence Windows Speed8 et la référence SSTP SoftEther de ce document sont d’autres trajets. Aucune des deux ne complète une case manquante du comparatif Npcap A1. Le champ `series` associe des conditions. `scope` et `provider` documentent le niveau d’observation. Les cellules vides conservent les métriques indisponibles. Le CSV distingue les trous de séquence UDP, le dénominateur, le pourcentage signalé et les datagrammes de charge déduits des octets reçus lorsque la taille est fixe. [MSS et reprise A1](NPCAP-MSS.md) · [Réconciliation des compteurs UDP](IPERF-RETOUR-ET-QUOTA.md) · [OpenVPN](OPENVPN-UDP-RX.md) · [IKEv2 et PPP](IPSEC-PPP.md)

## Rejeu et provenance

Les deux prélèvements utilisent le binaire iperf3 Linux 3.20 du relevé Guilhem, SHA-256 `41862b6f29d72eef193fe947d0f0451e377ea93374b3fe96b4808c64c7f3d4f6`. Les paquets WireGuard tools 1.0.20250521 et les dépendances ont été vérifiés via le cache APT. La référence SSTP réemploie le client sstpc 1.0.20, pppd 2.5.2 et l’archive SoftEther 4.41 du relevé précédent, SHA-256 `C766F92FC664CC95EB4B78D7C041A1E26DBD20D2E714438426C7BC45B146FFD9`. La copie de la fixture SSTP a pour source le script privé `guilhem-sstp/sstp.py`, SHA-256 `D787D409D782BD8DC38886E645F741DD0C5E7B826926CDCCEE3211ADDF89558B`.

[Le collecteur de mesure](../../../../lab/protocol-performance/measure_reference_latency.py) s’appelle dans la fixture après vérification du trafic bidirectionnel. Renseigner `KVP_REF_IPERF`, `KVP_REF_IPERF_LIB`, `KVP_REF_OUTPUT` et `KVP_REF_PASSES=3`. La signature `measure(provider, a, b)` reçoit par pair la commande d’entrée dans son namespace, l’IPv4 source, la carte attendue et les descripteurs à transmettre. Pour WireGuard, le point de mesure est entre les deux handshakes vérifiés et le retrait dans `crates/kvp-wireguard/tests/native_wg_lab.py`. Pour SSTP, il est entre la preuve de session unique et sa suppression administrative. Les deux restitutions ont réussi, y compris le refus de trafic après retrait. Le runtime de test, les identités et les routes restent dans les namespaces privés.
