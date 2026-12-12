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

## Prolongation du 12 décembre · mesure TCP seule et frontière de capture

Maxwell a rejoué une fenêtre TCP d’environ 60 s par réglage sur le même trajet Access virtuel, serveur 1.0.73, TAP 1.0.25, politique r14, quota ordinaire. Le MSS a été relu sur la socket de trafic. Les deux fenêtres correspondent à deux sessions admises, le témoin MSS ordinaire a été exécuté après le réduit. [Reçu du couple installé](../maxwell/p0-modes/npcap-1073-socket-mss.json)

| MSS effectif | Débit utile reçu | Captures acceptées | Hors taille avant le fabric | Hors taille parmi ces deux classes | Refus quota pont / hub |
|---:|---:|---:|---:|---:|---:|
| 1 460 octets | 2,460 Mbit/s | 12 846 | 1 964 | 13,26 % | 0 / 0 |
| 1 200 octets | 0,853 Mbit/s | 5 359 | 974 | 15,38 % | 0 / 0 |

La réduction de MSS n'a pas relevé le débit sur ces fenêtres. Le ratio exclut les autres indications invalides et porte sur le trafic du pont, sans filtre sur le flux TCP. Sur ce port Access, le compteur hors taille signifie `captured_length == wire_length > 1514`. Ces indications sont rejetées dans `Capture::read` avant la copie du tampon, l’entrée dans le fabric et le transport TLS. Les captures tronquées restent rejetées par une branche distincte. La différence de débit entre cette sonde et l’iperf à 1,03–1,05 Mbit/s ne mesure pas un gain entre versions. [Validation du pont](../../../../crates/kvp-server/src/ethernet_bridge.rs) · [Comparaison des quotas](../maxwell/p0-modes/npcap-1073-quota-comparison.json)

Le correctif `d1948cf7` supprime l’attente de 1 ms entre deux indications quand un rejet vient de consommer un enregistrement. Il est absent de la source `e4c2c209` du MSI 1.0.73 et présent dans `aa2273c1`, source du serveur signé 1.0.74. Le fichier du pont est identique entre cette dernière source et la branche de reprise. Ce correctif protège la cadence de lecture en présence de rejets. Il ne restitue aucun des octets rejetés. Son effet sur le débit du pont doit être mesuré avec le serveur 1.0.74 déjà signé et le même chemin virtuel si le prévol confirme une topologie comparable. Les MSI ont d’autres différences de source. [Sources des paquets et empreintes](../../../RECETTE_OPERATEUR_20261214.md#candidats-installés-et-vérifiés)

Le fournisseur confirme que RSC peut présenter à Npcap des unités plus grandes que le MSS ou que la taille maximale du lien. L’A/B/A du 5 décembre relie ces indications au RSC sur son propre banc. Le contrat `pcap_next_ex` pour Ethernet ne transmet que l’en-tête PCAP et les octets capturés. Le code publié de Npcap au 11 décembre dérive la longueur de sa copie du `NET_BUFFER_DATA_LENGTH` et exporte les longueurs BPF. Le compte RSC et les informations de checksum sont des métadonnées NDIS distinctes. Les règles de coalescence peuvent agréger des ACK différents et reconstruisent les en-têtes et les checksums sur l’unité agrégée. La longueur et les checksums de la capture ne donnent donc ni la provenance ni les trames d’origine. Un correctif transparent exige un fournisseur qualifié avant coalescence ou un contrat de métadonnées suffisant. Aucun de ces contrats n’est fourni par le chemin actuel. [Constat de l’éditeur](https://github.com/nmap/npcap/issues/817) · [Code Npcap de référence](https://github.com/nmap/npcap/blob/010dfb63ec3a31ddd0f4ec713e7b241b28bbb6f9/packetWin7/npf/npf/Read.c) · [Règles Windows](https://learn.microsoft.com/en-us/windows-hardware/drivers/network/rules-for-coalescing-tcp-ip-packets) · [A/B/A historique](../../ssl-p0-rsc-20261210/RELEVE.md)

Pour attribuer les rejets au flux de mesure et à la coalescence sur le LAN virtuel actuel, corréler dans une fenêtre TCP seule les intervalles de séquences vus en amont et au point de capture, les longueurs indiquées et capturées, le VLAN éventuel et les retransmissions de la socket intérieure. Conserver les deltas de quota et les files du pont et du port TAP sur la même fenêtre. Un delta RSC de l’interface fournit un indice complémentaire et reste agrégé. Une capture ouverte au même point que Npcap ne constitue pas un témoin indépendant en amont. [Contrat de lecture Npcap](https://npcap.com/guide/wpcap/pcap_next_ex.html) · [Compteurs RSC de miniport](https://learn.microsoft.com/en-us/windows-hardware/drivers/network/oid-tcp-rsc-statistics)

### Contrôles locaux sur la source de reprise

- Windows GNU, `cargo test --locked --offline -p kvp-server --lib -- capture_tests generation_tests` · **16 réussis**. Refus des longueurs incohérentes, borne Access et trunk, tags, cadence, génération, ACL et quotas isolés.
- `cargo test --locked --offline -p kvp-server --lib -- managed_ad signed_local_withdrawal_preserves_live_witness_traffic time_only_renewal_keeps_tls_traffic password_and_ad_subject_ingress_quota_to_bridge` · **6 réussis**. TLS sur boucle locale et décisions d’annuaire injectées. Vérification du maintien du témoin, de l’expiration initiale et du retrait de droits.

La recette de lundi peut exercer le débit TCP sur L3 routes seules avec les binaires prouvés et le pont L2/DHCP à 4 Mbit/s UDP sur une cellule distincte. Le TCP LAN vers TAP et le trunk sur carte physique restent à qualifier. [Recette opérateur](../../../RECETTE_OPERATEUR_20261214.md) · [Matrice native](../maxwell/MATRICE.md)
