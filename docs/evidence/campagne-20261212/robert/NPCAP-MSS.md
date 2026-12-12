# Npcap A1 · diagnostic MSS par socket · 12 décembre 2026

Sur le banc Windows privé de Maxwell, 1.0.72 / 1.0.24 en r8 quota ordinaire, le TCP P1 LAN→TAP a livré 1,031 Mbit/s sur une fenêtre de 60 s. L’UDP à 4 Mbit/s passe sans trous et l’UDP à 16 Mbit/s livre 9,574 Mbit/s. Les deltas pour les trois charges sont 989 captures hors taille, 40 681 refus de quota et zéro rejet de file. Cet intervalle agrégé ne permet pas de rattacher les 989 captures à la seule cellule TCP. Le compteur est alimenté avant le fabric par `Captured::Oversized`. Pour access, la limite est 1 514 octets capturés complets. Pour trunk, la limite est 1 518 avec tag vérifié. Les refus taille, quota et file sont distincts.

## Valeur réellement appliquée

Avec le portage Speed8 iperf3 3.22 / Cygwin 3.6.10, `-M 1200` termine avec code 0 sur la boucle IPv4. La modification TCP_MAXSEG est une opération sans effet dans Cygwin. Une option acceptée et le champ JSON `start.tcp_mss_default` de la socket de contrôle ne prouvent donc pas le MSS du flux de données. [Traitement de TCP_MAXSEG par Cygwin](https://cygwin.com/cgit/newlib-cygwin/tree/winsup/cygwin/fhandler/socket_inet.cc)

La [sonde par socket](../../../../lab/protocol-performance/Measure-TcpSocketMss.ps1) ouvre une connexion TCP IPv4 et lit le MSS de cette même socket. Après connexion, elle borne le MTU IPv4 **de la socket uniquement** avec `IP_USER_MTU=1240`. Elle exige la relecture du MTU effectif, du MSS réduit à 1 200 et du même MSS après envoi. Le récepteur n’accepte que le pair déclaré. L’adresse source, l’index, le préfixe, le saut et la MTU de l’interface sont vérifiés en lecture seule. [Options IPv4 Winsock](https://learn.microsoft.com/en-us/windows/win32/winsock/ipproto-ip-socket-options) · [MSS dans TCP_INFO_v0](https://learn.microsoft.com/en-us/windows/win32/api/mstcpip/ns-mstcpip-tcp_info_v0)

Sur Windows PowerShell 5.1, deux processus et une connexion de boucle locale. Le MSS lu par `SIO_TCP_INFO` passe de 65 495 à 1 200 et reste à 1 200 après envoi. Les deux rôles comptent exactement 646 184 960 octets sur environ 3 s. L’index et la MTU de l’interface restent stables. Cette mesure atteste le mécanisme de diagnostic. [Reçu Windows expurgé](socket-mss-loopback.json)

## Cellule confiée à Maxwell

Sur le seul sens LAN→TAP A1, exécuter `Receive` côté TAP, puis `Send` côté LAN avec `-Seconds 60 -SocketMtu 1240` et le même port TCP autorisé que l’A1. Examiner séparément ce cas au harnais TCP équivalent en charge de transfert, avec son propre chronométrage sans omission iperf. Le comparer qualitativement à la fenêtre initiale. Encadrer la seule mesure TCP par les relevés de pont, hub et files, avec mêmes identité, génération, PID, r8, socket TLS et route. Conserver le compte émetteur, l’heure, les octets et la durée du récepteur. Si les captures passives autorisées sont disponibles, identifier le flux et comparer segments IP et tailles remontées par Npcap.

La cellule n’entre pas dans les médianes A/B/A du quota. Reprendre le plan A/B/A à paramètres identiques pour ses propres fenêtres. Un retour du débit couplé à la chute des hors-taille motive l’attribution au point de capture. Des hors-taille persistants avec MSS effectivement réduit demandent de relever l’indication précise. Si le débit reste bas et les hors-taille s’arrêtent, examiner une autre frontière. Le banc natif et la corrélation finale restent chez Maxwell.

## Relecture des deux orientations A1

Les deux séries de la r8 ont maintenant un reçu complet avec moteur et socket stables selon le manifeste de Maxwell. Les mêmes charges et tailles sont lancées depuis chacun des émetteurs du trajet virtuel. Les deltas ci-dessous couvrent TCP P1, UDP 4 et UDP 16 Mbit/s de chaque orientation. Les fenêtres TCP seules restent à instrumenter pour attribuer les rejets hors taille.

| Sens | TCP P1 (Mbit/s) | UDP 4 Mbit/s reçu | UDP 16 Mbit/s reçu | Hors taille Npcap | Quota entrée Npcap | Quota hub |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| LAN → TAP | 1,031 | 3,999 | 9,574 | 989 | 40 681 | 40 681 |
| TAP → LAN | 10,584 | 4,000 | 9,418 | 13 | 0 | 42 936 |

La charge TCP est environ dix fois plus lente en LAN → TAP. Le quota du hub évolue dans les deux orientations. Dans le sens LAN → TAP, le delta correspond au compteur du pont. Dans le sens TAP → LAN, le compteur du pont reste à zéro et le hub compte les refus du chemin client. Les pertes de charge utile UDP restent lisibles à partir des octets livrés. À 1 200 octets, les deux fenêtres à 16 Mbit/s offrent environ 1 667 datagrammes/s et livrent 59 995 et 58 947 datagrammes comptabilisés. L’orientation TCP et l’écart de captures renforcent la priorité de l’essai sur la réception Npcap. La cause reste à confirmer avec la cellule MSS et ses deltas propres.

Sources privées Maxwell `npcap-A1-r8.jsonl` et `npcap-A1-summary-r8.jsonl`. Lecture en local, et mandat du banc maintenu chez Maxwell.
