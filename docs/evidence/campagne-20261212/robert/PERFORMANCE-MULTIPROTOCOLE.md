# Performance multi-protocoles · 12 décembre 2026

Les deux fenêtres natives TAP de Maxwell isolent un plafond de trames. Le profil de charge du 1.0.71 livre environ 10 000 datagrammes de 1 200 octets en 10 s à 16 Mbit/s offerts, dans chaque sens. Les mesures de perte absolue et les réconciliations iperf figurent dans le reçu dédié. La recette Npcap A1/B/A2 concerne deux opt-in distincts, LAN vers client admis et client vers pont. La recette A1/B/A2 sur LAN virtuel mesure le chemin Npcap du banc. Le trunk demande en plus l’observation des tags sur le fil. [Retour iperf et TAP](IPERF-RETOUR-ET-QUOTA.md) · [Contrôles du pont et du trunk](../frank/PONT-NPCAP-PHYSIQUE.md)

## Contrôles Windows locaux TLS et WSS

Source `65610a53`, Rust GNU 1.99.1 optimisé. Les sources Rust de fabric TLS et WSS sont identiques dans `3ec1969e`. La suite `ssl_tls_fabric` donne 11 contrôles réussis, avec le test d’endurance exécuté séparément. Trois rejeux de 1 Mio par paire et contrôle SHA-256 donnent, à charge native de fixture et sans attente, 180,81 et 180,80 Mbit/s médians avec lots de 1, 203,46 et 203,40 Mbit/s avec lots de 4. La charge cadencée à 4 Mio atteint 9,53 Mbit/s médian dans chaque sens. L’endurance de 90 s livre 17 974 trames et 12 497 286 octets vérifiés par sens au rythme de la fixture. La capacité de file est constante. Les fixtures switch et serveur passent 24 vérifications de switch et 4 vérifications des quotas signés.

Le nouveau profil compare le fabric commercial signé en TLS/TCP et en WSS direct sur boucle locale. Il vérifie chaque octet de 600 trames de 1 514 octets par direction et par passage. Les trois passages font tourner l’ordre des profils, et chaque trame est reçue avant l’envoi de la suivante. L’intervalle mesuré inclut les deux piles de fixture, la sérialisation et le trajet moteur. Le p95 porte sur l’intervalle envoi applicatif vers réception applicative. Ces fenêtres courtes restent sous 1 000 trames par port et isolent le coût de transmission à faible concurrence.

| Transport fixture | Débit utile médian 1→2 / 2→1 (Mbit/s) | p95 médian 1→2 / 2→1 (µs) |
| --- | ---: | ---: |
| TLS/TCP | 223,96 / 225,90 | 110,3 / 99,3 |
| WSS direct | 178,17 / 180,11 | 110,2 / 129,2 |
| WSS direct, TCP_NODELAY pair de test | 193,33 / 169,24 | 102,6 / 137,8 |

Sur ce rejeu, la médiane WSS par défaut est environ 20 % sous TLS/TCP dans les deux sens. La variation de TCP_NODELAY côté fixture donne des effets de signes contraires selon le sens, avec des étendues chevauchantes. Le client .NET actif configure déjà TCP_NODELAY. Un essai avec le client installé doit distinguer coût TLS du fabric, coût WebSocket, proxy éventuel et TAP/Wintun. Le proxy CONNECT est vérifié fonctionnellement dans la fixture croisée de Frank et dans les reçus de Maxwell, sans comparatif de débit à charge égale à cette date. [18 fenêtres directionnelles vérifiées](wss-loopback.csv) · [Interopérabilité WSS/CONNECT](../frank/WSS-CLIENT-COMMERCIAL.md) · [Reprise native](../maxwell/MATRICE.md)

Commandes locales, avec `$target` et `$output` privés dans le worktree et la chaîne Rust Windows disponible.

```powershell
cargo test --locked --offline --release -j 1 -p kvp-server --test ssl_tls_fabric --target-dir $target
$env:KVP_TLS_SOAK_SECONDS = '90'
cargo test --locked --offline --release -j 1 -p kvp-server --test ssl_tls_fabric --target-dir $target -- tls_fabric_keeps_bidirectional_sessions_during_sustained_traffic --exact --ignored
& .\lab\protocol-performance\Measure-WssFabricCost.ps1 -OutputDirectory $output -CargoTargetDirectory $target
```

## Analyse des familles sur les mesures Linux acquises

Rapport P4/P1 du débit utile, trois secondes par cellule. Les retransmissions sont celles de l’émetteur TCP, normalisées par Gio reçu en P4. Elles incluent aussi les répétitions éventuelles d’un segment. Cette mesure sert à choisir des observations discriminantes pour chaque famille. Elle ne s’interprète pas comme un pourcentage de perte et les chemins Linux diffèrent des chemins Windows installés. Les 22 offres UDP à 10 Mbit/s du relevé initial sont toutes sous les débits TCP étudiés. [Données d’entrée et conditions de charge](../guilhem/MATRICE.md) · [Compteurs source](../guilhem/mesures.json)

| Famille | P4/P1 aller / retour | Retransmissions par Gio utile en P4 aller / retour | Vérification discriminante |
| --- | ---: | ---: | --- |
| Référence veth Linux | 3,51 / 3,71 | 0,04 / 2,07 | La référence en mémoire fixe le témoin local. Pour Windows, reprendre une référence sur le trajet physique ou virtuel attesté du banc. |
| OpenVPN Community, contrôle Python | 1,08 / 0,91 | 13 328 / 13 539 | Référence immédiate pour l’effet du tampon UDP. |
| OpenVPN Community, contrôle Rust | 0,98 / 1,01 | 12 506 / 15 357 | La reproduction Rust et la contre-épreuve Community isolent les rejets du tampon de réception. Tester un plafond borné par socket sur le fournisseur Windows lorsqu’il est disponible. |
| SSTP SoftEther | 1,12 / 1,02 | 640 / 192 | P4 à 317 / 671 Mbit/s et p95 ICMP à 16,4 ms. Les MTU 1 350/1 500 et les coûts utilisateurs diffèrent par sens. Faire une variation à MSS commun, puis relever la file PPP, la charge du proxy/serveur et les retransmissions TCP internes et externes séparément. |
| WireGuard noyau | 0,94 / 1,05 | 0 / 0 | Le débit local change peu avec quatre flux. Observer d’abord les temps noyau par cœur et les compteurs d’interface/UDP, puis rejouer sur WireGuardNT installé. |
| Site IKEv1/PSK | 3,65 / 3,10 | 2 217 / 2 496 | Mesurer fenêtres par NAT-T et sans NAT-T selon le scénario approuvé. Suivre ESP, sélecteurs, files, erreurs XFRM et CPU noyau, ainsi que l’impact du renouvellement de SA. |
| Site IKEv2/PSK | 4,43 / 4,46 | 2 018 / 1 682 | Le gain P4 sur ce banc Linux motive les tests de parallélisme et la séparation CPU d’un seul flux/plusieurs. Sur Windows, observer le trajet WFP/routage et les SA réellement chargées. |
| Accès IKEv2 certificat, géré / direct | 4,79 / 4,09 et 4,60 / 4,81 | 1 931 / 1 412 et 2 296 / 1 806 | Contrôler à charge identique les frontières de l’implémentation du bail, du chemin paquet Windows, du TUN/Wintun et du chiffrement. Le rapport géré/direct agrège des trajets distincts sur Linux. |
| L2TP/IPsec PPP, géré / direct | 0,88 / 0,97 et 1,07 / 1,06 | 15 539 / 19 331 et 19 838 / 20 024 | Priorité d’attribution après OpenVPN. La densité P4 dépasse celle d’OpenVPN dans le retour géré et les deux sens directs. Corréler pertes à l’entrée PPP, UDP L2TP déchiffré, ESP et TUN, puis faire varier la charge à taille fixe et le MSS à charge fixe. La topologie source emploie MTU 1 280. Les mécanismes de pertes restent à observer. |

## Comparaison native attendue

Le même lanceur Windows et les mêmes options font les quatre dossiers `Native`, `SoftEther`, `Before` et `After` sur un trajet attesté. À chaque stage, vérifier la provenance et les versions actives, les deux initiateurs physiques et les routes, les MTU et offloads, l’UDP à plusieurs taux, le TCP P1/P4, les ressources et les pertes. Pour le diagnostic de quota, accompagner chaque taux UDP de compteurs avant/après sur la même génération et utiliser le total d’octets au récepteur. Les quatre dossiers sont comparés en conservant durée, échauffement, profils et nombre de répétitions. Si une référence SoftEther sur trajet équivalent manque pour une famille, la matrice la conserve manquante. Les débits Windows Speed8 historiques restent liés à leur propre chemin. Les critères de qualification native exigent aussi l’admission, les refus et la restitution. [Lanceur, collecte et comparaison](../../../../lab/protocol-performance/README.md) · [Référence Windows datée](../maxwell/native-speed8.csv)
