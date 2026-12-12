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

Sur 1.0.71, les deux fenêtres initiées physiquement ont réussi à environ 9,98 Mbit/s TCP. À 1 200 octets UDP et 16 Mbit/s offerts, l’émetteur comptait 16 707 et 16 690 datagrammes. Le récepteur en a perdu 6 708 et 6 690. Il reste respectivement 9 999 et 10 000 datagrammes sur des offres nominales de 10 s. Le modèle du port ordinaire, 1 000 trames/s soit 9,6 Mbit/s de charge UDP, prédit environ 10 000 datagrammes reçus dans la fenêtre nominale. Les compteurs globaux du hub, de 7 232 et 7 452, débordent ces cellules et incluent les autres charges et trames de leur intervalle. À 4 Mbit/s, 8 336 datagrammes cumulés et zéro perte. Un balayage natif à 600 puis 1 200 octets permet de vérifier que le genou se déplace avec le nombre d’octets par trame. [Valeurs directionnelles natives](../maxwell/reprise/reference-native-1071.json)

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
