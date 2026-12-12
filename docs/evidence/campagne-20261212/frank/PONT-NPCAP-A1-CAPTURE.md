# Pont Npcap P0 · lecture du premier A1 et traitement des rejets

12 décembre 2026. Reçu privé de Maxwell à 13 h 56 Paris, serveur 1.0.72, client 1.0.24, politique r8, LAN Hyper-V privé vers Npcap puis TAP. Le PID et le socket TLS sont restés identiques sur les trois fenêtres de 60 s. Aucun résultat de carte physique ou de tags 802.1Q n’est tiré de ce trajet.

| Charge | Observation du récepteur |
| --- | --- |
| TCP, un flux, MSS 1 460 octets | 1,031 Mbit/s |
| UDP 1 200 octets, offre 4 Mbit/s | 3,999 Mbit/s, 0 perte sur 24 998 datagrammes |
| UDP 1 200 octets, offre 16 Mbit/s | 9,574 Mbit/s, 40 168 pertes sur 100 163 datagrammes |

Les deltas agrégés du pont donnent 40 681 refus de quota et 989 indications hors taille, avec zéro file pleine ou fermée. Le débit UDP sous forte charge est proche des 9,6 Mbit/s de charge utile correspondant à 1 000 datagrammes de 1 200 octets par seconde. Les deltas des trois fenêtres ensemble ne permettent pas d’allouer les 989 rejets à TCP. Les deux états de synthèse A1 expurgés indiquent r8 et même moteur/socket. Empreinte du fichier de synthèse local privé `7366949C13CBE883B9E90FE89902010AC5CBDB19D3807FEF42690CA8F701D71D` au moment de la lecture.

## Capture, taille et cadence

Sur un pont access, `capture_length` exige une indication complète et refuse toute longueur supérieure à 1 514 octets. Un trunk peut accepter une trame complète jusqu’à 1 518 octets si le parseur du fabric reconnaît le tag. Le rejet de taille arrive avant lecture du tampon et avant le quota et les ACL du fabric. Les champs fournis par `pcap_next_ex` ne contiennent pas l’origine NDIS de la coalescence ni les limites des segments reçus. Une resegmentation fondée sur la seule longueur serait injustifiée. La contre-épreuve du 5 décembre relie le RSC au même type de symptôme sur son trajet. [Relecture du 5 décembre](../../ssl-p0-rsc-20261210/RELEVE.md)

Le poller traitait une indication rejetée comme une file sans travail et dormait 1 ms entre deux rejets quand aucune injection n’était en attente. Il distingue désormais une indication consommée d’une file vide, conserve les mêmes refus et cède périodiquement le processeur sur une succession de 64 rejets. L’attente d’une file réellement vide, les quotas, les ACL et les contrôles d’admission et de génération conservent leurs parcours. Le lot ne modifie aucun offload ni réglage système.

## Vérification et limite

- `cargo test --locked --offline -p kvp-server --lib ethernet_bridge::capture_tests` donne 3 succès. Les deux tests historiques de taille/access/trunk passent et le test de cadence distingue file vide, injection en attente, rejet, rafale et trame valide.
- `cargo check --locked --offline -p kvp-server --bin kvp-server-production` réussit. La modification suit séparément la construction des candidats 1.0.73/1.0.25 lancée sur `e4c2c209`.
- La mesure discriminante reste une fenêtre TCP avec compteurs avant/après, même trajet, PID, révision, socket et réglages. Le correctif de cadence n’atteste aucun gain, et ne restaure aucune donnée déjà rejetée. Les tests de performance et le banc restent sous la coordination de Robert et Maxwell.
