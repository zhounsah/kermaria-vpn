# P0 · 1.0.24, reprise signée et Npcap en LAB · 12 décembre 2026

**NO-GO production.** Le serveur 1.0.72 et le client 1.0.24 ont été installés sur les VM privées P0 et Speed8. Le candidat client vient de 235b7a780fc058035fba7d6e6170c5d198b5f73f. Windows Installer a rendu 0. Les 1 118 fichiers installés correspondent au manifeste et les neuf binaires vérifiés séparément, dont Wintun, ont une signature Authenticode valide. [Reçu du candidat et de la CLI](client-1024-cli.json)

## CLI du client installé

Les commandes de statut, profils, cartes, diagnostics et OFF échangent avec le superviseur installé et rendent du JSON avec code 0. Le contrôle final retrouve Idle. La liste expose une carte TAP éligible. Le premier relevé exigeait du JSON sur stdout pour les refus et les avait marqués en échec. Le rejeu des seuls refus confirme les codes 2, 2 et 3, des diagnostics dédiés et expurgés sur stderr, stdout vide et état Idle avant et après. Deux périphériques réseau Wintun sont présents au prévol. Leur activation par une session et le trafic IPv4 L3 restent à éprouver. [Détail](client-1024-cli.json)

## Reprise du droit et de la CRL de recette

Le moteur 1.0.72 a démarré avec la révision 6 expirée en administration_only. La reprise avec le signataire historique, par le parcours de renouvellement autorisé, est observée en r7 avec état engine_rights_match et aucune différence des droits. La CRL TCP/8085 expirée renvoyait 503. Le renouvellement par la CLI PKI du LAB a avancé le numéro de 1 à 2, avec le même émetteur, les mêmes émissions et révocations. Le serveur et le client ont reçu HTTP 200 et le même SHA-256. Le registre et le point monotone actualisés ont été archivés en privé pour la restitution. [Relevé de reprise](p0-l2-bridge-renewals.json)

## Parcours L2 et premier refus L3

Le moteur charge les bibliothèques Npcap de Windows et ouvre le VLAN 61 de recette sur le commutateur Hyper-V privé. L’export L3 du compte L2 est refusé avec HTTP 409 et profile_access_not_applied. Le rattachement signé r8 du vrai TAP Speed8 au compte L2 existant a été vérifié dans le moteur. Le profil L2 officiel est approuvé et importé, le client se connecte en TLS/TCP et reçoit un bail IPv4 sur le TAP. La carte et le commutateur physiques ainsi que le 802.1Q sur le fil restent à qualifier. [État du pont, refus et bail](p0-l2-bridge-renewals.json)

L’option 2 du grant L3 et le transit vers le TAP du second hub nécessitent les MSI signés contenant le contrat complet. Les versions réservées sont serveur 1.0.73 et client 1.0.25, sous réserve d’intégration et de validation. Les contrôles de DNS, d’expiration, de rejeu et de continuité du témoin L2 sont distincts du premier refus d’export.

## Référence A1 avec le quota ordinaire signé en r8

TCP à un flux et UDP intérieur de 1 200 octets, un passage de 60 s par charge à chaque orientation. Sources initiatrices distinctes, état du pont, socket TLS et PID stables sur chaque série, plafond de 24 Gio tenu. [Mesures et OFF](npcap-a1-r8.json)

| Sens | TCP reçu | UDP 4 Mbit/s reçu, pertes | UDP 16 Mbit/s reçu, pertes | Deltas pont / hub |
| --- | ---: | --- | --- | --- |
| LAN virtuel → Npcap → TAP | 1,031 Mbit/s | 3,999 Mbit/s, 0 % | 9,574 Mbit/s, 40,170 % | 40 681 refus de quota en entrée, 989 captures hors taille, 40 681 au compteur de quota du hub |
| TAP → Npcap → LAN virtuel | 10,584 Mbit/s | 4,000 Mbit/s, 0 % | 9,418 Mbit/s, 40,420 % | 0 refus de quota en entrée, 13 captures hors taille, 42 936 au compteur de quota du hub |

Les compteurs couvrent chaque série de trois charges. Une cellule TCP isolée est nécessaire pour attribuer les captures hors taille au trajet ou à la charge. L’arrêt par la CLI installée a coupé la session active, déconnecté le TAP et laissé zéro socket vers le moteur. Les comparaisons des quotas signés doivent reprendre sur un couple constant, après la cellule Wintun prioritaire.

## Candidats installés 1.0.73 et 1.0.25

Les deux mises à niveau client et la mise à niveau serveur rendent le code MSI 0. Les contrôles rendent 2 396 fichiers concordants sur le serveur et 1 118 sur chacun des clients. La révision r9 des deux hubs est appliquée, puis son renouvellement r10 est vérifié champ pour champ par la reconstruction du hash r9. [Reçu du couple installé](grant-and-npcap-r10-1073.json)

L’export L3 sans signataire répond HTTP 409. Après configuration du signataire dédié, son empreinte SPKI publique est confirmée par la gestion et l’export réussit. Le client refuse la revue héritée et une empreinte d’approbation divergente, puis accepte l’import explicite. À ON, le moteur journalise un refus d’émission du droit réseau Password. Le TAP de transit atteint l’écoute TCP, puis la source transport est refusée par la liste attribuée à cette instance. Après les deux tentatives, les clients répondent à OFF et reviennent au repos. [Refus et états](grant-and-npcap-r10-1073.json)

Le contrôle L2 du pont Npcap est réussi sur le même couple après remise en ligne du pair DHCP. Révision r10, socket TLS et PID stables sur chaque série. TCP reçu de 1,048 et 10,508 Mbit/s selon le sens. L’UDP à 4 Mbit/s passe sans perte. À 16 Mbit/s offert, les pertes atteignent 40,123 et 40,702 %. Le retour à OFF laisse zéro socket de session. [Fenêtres de 60 s et compteurs](grant-and-npcap-r10-1073.json)

## Comparaison des quotas signés en Npcap

Serveur 1.0.73 et client 1.0.25 constants. Le quota du pont en r11 et celui du sujet en r13 sont testés séparément. Chaque opt-in porte 2 000 trames unicast par seconde. Le retour aux deux réglages ordinaires est relu en r14 avant le rejeu. Les six séries gardent chacune le même PID, la même révision et la même socket. Durée de 60 s par charge, UDP intérieur de 1 200 octets, TCP à un flux. [Mesures, compteurs et OFF](npcap-1073-quota-comparison.json)

| Sens et étape | TCP reçu | UDP 16 Mbit/s reçu | Pertes UDP |
| --- | ---: | ---: | ---: |
| LAN → TAP, ordinaire r10 | 1,048 Mbit/s | 9,519 Mbit/s | 40,123 % |
| LAN → TAP, quota pont r11 | 1,031 Mbit/s | 16,000 Mbit/s | 0 % |
| LAN → TAP, ordinaire rétabli r14 | 1,048 Mbit/s | 9,481 Mbit/s | 40,757 % |
| TAP → LAN, ordinaire r10 | 10,508 Mbit/s | 9,385 Mbit/s | 40,702 % |
| TAP → LAN, quota sujet r13 | 19,915 Mbit/s | 15,997 Mbit/s | 0 % |
| TAP → LAN, ordinaire rétabli r14 | 10,502 Mbit/s | 9,548 Mbit/s | 39,671 % |

À 4 Mbit/s offerts, l’UDP passe sans perte sur les six fenêtres. Dans le sens LAN vers TAP, le quota pont supprime les pertes UDP à 16 Mbit/s et les refus de quota de la série. Le TCP et les captures hors taille, 980 à 992 par série, demeurent du même ordre. La preuve situe l’autre limitation au voisinage de la capture. L’attribution à des trames TCP particulières et le résultat d’une cellule à MSS borné restent à qualifier. Les preuves concernent le LAN virtuel isolé et un vrai pont Npcap. La cellule physique 802.1Q et un témoin SoftEther de trajet équivalent restent ouverts.
