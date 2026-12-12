# Retour iperf 3.22 et plafond TAP · reprise du 12 décembre 2026

Mesure locale Windows 10.0.26300, iperf 3.22 Speed8 avec Cygwin 3.6.10, Python 3.14.7. Base produit `65610a53`. Le relais et les deux processus iperf sont liés exclusivement à la boucle IPv4. La charge reverse est de quatre flux à 3 Mbit/s chacun pendant 3 s. Le relais préserve les octets et retarde uniquement la fin du JSON de contrôle envoyé par le pair, après `EXCHANGE_RESULTS`.

| Sortie optionnelle du pair | Attente injectée après le préfixe | JSON annoncé / préfixe en octets | Issue côté client |
| --- | ---: | ---: | --- |
| Non | 0 s | 731 / 731 | succès, 4 718 592 octets reçus |
| Oui | 0 s | 5 509 / 5 509 | succès, 4 718 592 octets reçus |
| Oui | 0,25 s | 5 534 / 1 460 | succès, 4 718 592 octets reçus |
| Oui | 12 s | 5 538 / 1 460 | sortie 1, lecture courte avec `errno=0` |
| Non | 12 s | 696 / 695 | sortie 1, lecture courte avec `errno=0` |

Le couple taille annoncée / taille reçue vient de la lecture du JSON à longueur préfixée lors de l’échange de résultats, après la fermeture normale des sockets de données côté serveur. Les trois succès valident les octets utiles au récepteur. Dans les deux erreurs, le message de contrôle complet produit précédemment par le pair contient 4 718 592 octets envoyés. Le client quitte sans résumé complet côté réception. Une lecture fractionnée à 1 460 octets avec intervalle court passe. Un retard du reliquat suffit à produire la forme de l’erreur vue par Maxwell. Sans sortie optionnelle, le bloc est environ huit fois plus court dans cette fixture. Il reste obligatoire. La branche amont permet plusieurs sorties courtes, selon EOF, interruption ou échéance de lecture. Le test local exerce seulement un retard contrôlé. La cause du reliquat manquant sur le TAP de Maxwell exige un relevé de fermeture et des séquences du contrôle aux deux extrémités. [Lecture et échange amont](https://github.com/esnet/iperf/blob/3.22/src/iperf_api.c) · [Lecture réseau amont](https://github.com/esnet/iperf/blob/3.22/src/net.c) · [Fenêtre native](../maxwell/reprise/RECETTE.md)

Sur 1.0.71, les deux fenêtres initiées physiquement ont réussi à environ 9,98 Mbit/s TCP. À 1 200 octets UDP et 16 Mbit/s offerts, les bruts du client et le JSON embarqué du pair dissocient le compte émetteur, l’étendue des séquences au récepteur et les octets livrés. Les valeurs sont après une seconde d’omission, pour une offre nominale de 10 s.

| Sens | `sum_sent.packets` client | `sum_received.packets` | `lost_packets` | `lost_percent` client | `lost_percent` récepteur | Octets reçus / durée récepteur | Datagrammes livrés comptabilisés |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| B → A | 16 666 | 16 707 | 6 708 | 40,249610 % | 40,150835 % | 11 998 800 / 10,503861 s | 9 999 |
| A → B | 16 653 | 16 690 | 6 690 | 40,172942 % | 40,083883 % | 12 000 000 / 10,251296 s | 10 000 |

Dans le JSON **client** 3.22, `sum_received.lost_percent` reprend le ratio générique calculé avec le nombre d’émissions (`total_packets`), alors que `sum_received.packets` expose le compte de séquences du récepteur. Le rapport du **pair récepteur** utilise sa propre étendue pour le ratio. Par exemple, 6 708 / 16 666 donne exactement 40,2496099844 % et 6 708 / 16 707 donne 40,1508349793 %. L’écart d’environ 0,1 point vient du dénominateur. Le code fige les compteurs d’omission à chaque extrémité et, côté réception, avance la séquence maximale et comptabilise ses trous. Une arrivée hors ordre peut compenser un trou. Dans ces deux bruts, `out_of_order` vaut zéro et les dernières fenêtres récepteur, qui prolongent la fin utile de 0,496 s et 0,247 s, livrent zéro octet. Les bruts ne permettent pas d’associer l’écart de 41 ou 37 à des datagrammes individuels à la frontière d’omission. [Agrégation et omission dans iperf 3.22](https://github.com/esnet/iperf/blob/3.22/src/iperf_api.c#L4410-L4431) · [Séquences UDP dans iperf 3.22](https://github.com/esnet/iperf/blob/3.22/src/iperf_udp.c)

Le débit utile vient des octets et de la durée du récepteur. La division par 1 200 donne le nombre de datagrammes reçus comptabilisés à taille fixe, sans établir l’unicité des séquences. Les deux valeurs sont proches des 10 000 trames prévues par le quota ordinaire sur 10 s. Le débit mesuré reste 9,139 et 9,365 Mbit/s, en tenant compte des durées récepteur. Les compteurs globaux du hub, de 7 232 et 7 452, débordent ces cellules et incluent les autres charges et trames de leur intervalle. À 4 Mbit/s, 8 336 datagrammes cumulés et aucun trou signalé. Un balayage natif à 600 puis 1 200 octets permet de vérifier que le genou se déplace avec le nombre d’octets par trame. [Valeurs directionnelles natives](../maxwell/reprise/reference-native-1071.json)

La reprise TAP à TAP ne traverse aucune capture Npcap. Le correctif `530140f7` active un quota séparé signé dans le sens LAN vers client admis et réservé. Le correctif `cbeb8bb1` rend configurable le quota signé d’un compte L2 pour un unicast connu dans le sens client vers pont. Les deux conservent le quota ordinaire pour le trafic non éligible. Le test A1/B/A2 sur le même binaire avec une valeur signée variée dans un sens à la fois doit encadrer chaque série de lectures de `rateLimited`, `ingressRateLimitRejections` et `oversizedCaptureRejections`. Relever les trames capturées et injectées et les événements de file séparément. Un comparatif de versions ajoute la référence physique antérieure ou intermédiaire lorsque le trajet est identique. [Correctif d’entrée du pont](../../ssl-p1-performance-20261210/QUOTA-PONT-UNICAST-20261211.md) · [Correctif d’entrée du sujet](../../ssl-p1-performance-20261210/QUOTA-SUJET-UNICAST-20261211.md)

## Rejeu

```powershell
python -B lab/protocol-performance/measure_iperf_control.py --iperf $iperf --output $controlJson
powershell -NoProfile -File lab/protocol-performance/Test-VpnPerformanceLoopback.ps1 -IperfPath $iperf -OutputDirectory $privateRun -SkipServerOutput
python -B -m unittest discover -s lab/protocol-performance -v
```

Le diagnostic utilise le binaire et la DLL épinglés dans le lanceur. Il vérifie une lecture fractionnée complète et l’erreur terminale lors d’un retard contrôlé. Les erreurs restent exclues de la matrice. L’opérateur peut désormais varier la demande de sortie du pair avec `-SkipServerOutput` pour un essai d’isolement. Pour les comparaisons de débit entre étapes, employer un seul mode et deux initiateurs physiques sur ce trajet. [Reçu Windows expurgé](iperf-control.json)

## Fenêtre UDP par taux

Windows PowerShell 5.1 a exécuté un témoin `-UdpOnly` à 10 Mbit/s et 1 200 octets sur la boucle IPv4, trois secondes par sens avec une seconde écartée. Les deux cellules sont complètes. L’agrégateur restitue une offre de 1 041,67 datagrammes/s, 3 128 datagrammes reçus dans le premier sens et 3 123 dans l’autre, zéro perte. Cette option permet à Maxwell d’encadrer chaque taux de la courbe Npcap par des lectures de compteurs et produire un `queues.json` de la seule charge. Pour la courbe recettée, l’offre dépassant 1 000 datagrammes/s rend le compteur de quota observable si chaque datagramme se traduit par une seule trame. La boucle locale vérifie le comptage du harnais.
