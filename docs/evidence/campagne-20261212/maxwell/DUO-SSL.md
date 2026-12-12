# Duo Windows privé MSI-FRESH et Speed8

## Installation et trajet de référence

Le 12 décembre 2026 à 09 h 48 Paris, les deux VM ont rejoint leurs checkpoints de fixture avec TAP-Windows6 9.27.0. Les deux parents et les points d’origine ont été vérifiés. Le serveur A dispose de Secure Boot, vTPM et HVCI. Le client B est une VM Hyper-V de génération 1 sans prise en charge de Secure Boot. Le commutateur de transport est privé, sans port hôte, et sa passerelle historique est arrêtée. Aucune route par défaut n’est présente. La projection maximale avec le cycle Windows 11 parallèle était de 24 Gio. Cette VM Windows 11 est revenue à l’arrêt avant les mesures de comparaison.

Windows Installer a mis à niveau le serveur 1.0.66 vers 1.0.68 sur A et les clients 1.0.20 vers 1.0.22 sur A et B. Les trois codes sont 0. Les empreintes des trois images serveur et des quatre images client par VM correspondent aux extractions des MSI. Les services historiques relevés restent identiques. [Reçus d’installation](installed-tap-base.json)

## Mesure native directe sans VPN

Le trajet B vers A et son retour empruntent le commutateur virtuel privé. Le test vérifie l’interface et la route source à chaque mesure. iperf3 3.22 est lié à une seule adresse IPv4 de recette, avec des règles temporaires TCP, UDP et ICMP ciblées. Les 26 fenêtres du rejeu ont été vérifiées par le lanceur et par l’agrégateur. Les sorties privées, les métriques et les empreintes sont conservées sous la référence de mesure. Le pair est fermé et les trois règles sont retirées. [Détails et identités](native-speed8.json) · [Médianes et dispersion](native-speed8.csv)

| Charge utile au récepteur | B vers A | A vers B |
| --- | ---: | ---: |
| TCP 1 flux, médiane de 3 × 15 s | 6 523,37 Mbit/s | 6 181,27 Mbit/s |
| TCP 4 flux, médiane de 3 × 15 s | 12 676,10 Mbit/s | 13 167,69 Mbit/s |
| TCP 4 flux, endurance de 60 s | 15 374,00 Mbit/s | 13 278,29 Mbit/s |
| UDP offert à 2 puis 10 Mbit/s | 0 % de perte médiane | 0 % de perte médiane |

L’échauffement exclut la première seconde de chaque fenêtre. Les 20 échos ont répondu, dont 19 sous la résolution d’une milliseconde. Minimum, médiane et p95 sont donc sous cette résolution. L’écho IPv4 DF a atteint 1 500 octets, plafond essayé. Les débits concernent des VM sur un seul hôte. Les compteurs de retransmission sont ceux de chaque machine. Le portage iperf3 ne donne pas les retransmissions du socket pour ce parcours.

Le premier essai long a été écarté après neuf cellules complètes. Sur le deuxième passage TCP aller à quatre flux, l’émetteur a comptabilisé 15,0017 s environ et le récepteur 11,884592 s. Le seuil de 90 % a refusé cette mesure. Le rejeu complet a conservé les mêmes durées et paramètres. Le premier essai de vérification de 4 s est aussi exclu des résultats.

## Clôture de la session 41395

Le reçu final est daté de 10 h 23 min 43 s à Paris, avec le même SHA-256 sur l’hôte et le poste opérateur. Le flux de sortie du fil précédent était inaccessible. Les deux clients 1.0.22 ont obtenu l’admission L2 auprès du serveur 1.0.68, politique r2. Le test a livré 1 Mio par sens, avec égalité croisée des SHA-256. La série de débit s’est interrompue au prévol de charge. Le bloc de sortie levait une seconde exception sur la variable PowerShell $sampling, masquant la première.

À 10 h 25 min 30 s, une lecture indépendante par hôte Hyper-V et PowerShell Direct confirme les deux TAP déconnectés, DHCP IPv4 Enabled, zéro route ou adresse de test, zéro règle et écoute iperf et zéro session moteur. Le LAB réservait 20 Gio sur 24. Les deux invités restaient allumés sur le commutateur privé pour la suite. [Reçu du transfert et de la restitution](reprise-41395.json)

Le passage suivant, qui initialise la variable avant le prévol, révèle le refus du fournisseur Windows de statistiques sur le TAP. L’arrêt et la restitution passent de nouveau. Ce refus du harnais ne produit aucune mesure de débit.
