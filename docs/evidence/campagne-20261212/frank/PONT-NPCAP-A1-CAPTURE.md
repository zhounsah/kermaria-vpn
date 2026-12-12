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

## Comparaison du quota sur le couple signé 1.0.73/1.0.25

Relecture des reçus P0 A1G r10 et B1G r11 à 15 h 53 Paris. Les deux orientations A1G livrent du trafic sur le pont Access virtuel, et le reçu CLI OFF r10 confirme zéro socket extérieur restant. Trunk physique et réglages de performance gardent leurs propres critères.

| LAN vers TAP | A1G quota ordinaire r10 | B1G quota signé du pont r11 |
| --- | ---: | ---: |
| TCP reçu avec MSS 1 460 octets dans la référence | 1,048 Mbit/s | 1,031 Mbit/s |
| UDP 1 200 octets, offre 16 Mbit/s | 9,519 Mbit/s, 40 125 pertes | 16,000 Mbit/s, zéro perte |
| Indications hors taille de la série | 992 | 980 |
| Refus de quota en entrée du pont | 40 271 | 0 |
| Files du pont pleines/fermées | 0/0 | 0/0 |

Le changement signé du budget enlève ici le plafond UDP sans lever la limite du TCP. La comparaison écarte le quota d’entrée comme explication du débit TCP observé dans cette cellule. Le nombre d’indications rejetées reste agrégé sur les charges. Attribuer leur forme à un mécanisme précis exige la capture ou la mesure par fenêtre prévue par Robert. La comparaison est antérieure au correctif de cadence dans le binaire et ne mesure pas son effet.

Dans le sens TAP vers LAN du même couple, le reçu B2G r13 donne 19,915 Mbit/s TCP et 15,997 Mbit/s UDP à 16 Mbit/s offerts, sans perte UDP. La référence A1G dans ce sens donne 10,508 Mbit/s TCP et 9,385 Mbit/s UDP, avec 40 682 pertes sur 99 412 datagrammes. Le compteur de quota d’entrée du pont concerne l’autre sens. Ses 772 refus sur l’intervalle B2G ne s’attribuent pas au budget d’entrée du sujet. Le retour au quota ordinaire a sa propre cellule. Les deux orientations et les deux quotas ne se substituent pas l’un à l’autre dans l’interprétation du trajet.

Le reçu de synthèse A2G r14 confirme le retour des deux réglages ordinaires et OFF avec zéro socket extérieur. À 16 Mbit/s offerts, l’UDP se retrouve à 9,481 Mbit/s avec 40 764 pertes en LAN vers TAP, et à 9,548 Mbit/s avec 39 677 pertes en TAP vers LAN. Les TCP retombent ou restent à 1,048 et 10,502 Mbit/s respectivement. Les 990 indications hors taille en LAN vers TAP restent comptées sur l’ensemble de la série. Ce retour ferme la comparaison du quota sur le circuit Access virtuel. Aucune preuve physique 802.1Q ni cause certaine des grandes indications n’est ajoutée.
