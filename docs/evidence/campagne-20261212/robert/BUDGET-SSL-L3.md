# Budget SSL L3 entre Wintun et TAP · 12 décembre 2026

Sur Windows en LAB, le trajet TLS/TCP L3 direct serveur 1.0.74, Wintun 1.0.26 et TAP 1.0.25 a reçu 9,534 et 9,512 Mbit/s à 16 Mbit/s UDP offerts, avec 40,394 et 40,000 % de pertes. Chaque sens chargeait des datagrammes de 1 200 octets. Le plafond théorique à 1 000 datagrammes/s vaut 9,6 Mbit/s utiles. [Reçu Windows r5](../maxwell/p0-modes/wintun-long-r5.json)

| Sens | Premier budget, entrée client | Second budget, entrée du port d’injection | Sortie |
| --- | --- | --- | --- |
| Wintun → TAP | Port Wintun du hub source | Port du routeur du hub TAP | File de la session TAP |
| TAP → Wintun | Port TAP du hub source | Port du routeur du hub Wintun | File de la session Wintun |

Chaque budget ordinaire est de 1 000 trames/s. Le budget 128 de `dispatch_frame` limite le nombre d’injections pour le traitement d’une trame. Les limites de file et de voisinage interviennent à d’autres étapes. ARP, erreurs IPv4 émises par le routeur et datagrammes de transit empruntent les contrôles du fabric et du routeur.

## Contre-épreuve dans le moteur existant

La fixture envoie 1 667 datagrammes UDP de 1 200 octets dans une fenêtre logique et draine la file de sortie après chaque envoi. Le moteur charge une politique commerciale signée, applique les ACL et le droit /32, apprend les voisins via ARP et réinjecte le paquet avec TTL décrémenté. Elle mesure le dispatch, la sélection de budget et les refus. Les valeurs en Mbit/s de la preuve Windows ci-dessus conservent leur propre portée.

| Politique signée de la fixture causale | Wintun → TAP | TAP → Wintun | Témoin |
| --- | ---: | ---: | --- |
| Ordinaire | 1 000/1 667 | 1 000/1 667 | Refus à l’entrée du client émetteur |
| Budget L2 signé TAP → autre client L2 | 1 000/1 667 | 1 000/1 667 | 1 667/1 667 sur la paire L2 autorisée |
| Budget historique du seul certificat TAP | 1 000/1 667 | 1 000/1 667 | En retour, les 667 refus se déplacent du TAP au port du routeur côté Wintun |

Le certificat sert de témoin de causalité dans cette fixture. Le couple de recette utilise les admissions Password. L’effet symétrique observé en Windows est compatible avec les deux plafonds indépendants identifiés dans le moteur.

## Option signée et vérification de bout en bout sur boucle

L’auteur de politique et le moteur acceptent facultativement `router.subject_networks[].routed_peer_limits`. Chaque entrée référence un /32 déjà présent dans le droit réseau du sujet L3 et le sujet du TAP L2 par adresse, hub, port et identité. Le moteur résout le voisin déjà signé dans le hub de sortie déclaré. Chaque sens activé reçoit deux compteurs limités à la valeur explicitement choisie, un à l’entrée du client et un à la réinjection. Le budget ne s’applique qu’au flux IPv4 unicast attendu avec les deux admissions actives et le prochain port effectivement sélectionné par le fabric. La présence d’une ACL, les vérifications de grant, de MAC, de TTL, de MTU, de VLAN, de voisinage, de génération et de révocation continuent à déterminer le transit. Un homologue retiré rend l’annotation inactive. Les flux non appariés, les contrôles ARP, les erreurs produites par le routeur et les chemins physiques conservent leurs budgets. La taille des files est inchangée.

Le test de publication utilise quatre révisions signées dans le moteur commercial.

| Révision de fixture | Wintun → TAP | TAP → Wintun |
| --- | ---: | ---: |
| 1 ordinaire | 1 000/1 667 | 1 000/1 667 |
| 2 opt-in Wintun → TAP à 2 000 trames/s | 1 667/1 667 | 1 000/1 667 |
| 3 opt-in dans les deux sens à 2 000 trames/s | 1 667/1 667 | 1 667/1 667 |
| 4 retrait de l’annotation | 1 000/1 667 | 1 000/1 667 |

La 2 001e trame en retour est refusée dans la même fenêtre. Un contrôle ARP exerce le plafond ordinaire à 1 000 et le refus suivant. Le moteur conserve la génération TAP à chaque publication et ferme la session Wintun dont le grant de l’ancienne révision est devenu caduc. Une destination hors /32 est refusée. Le retrait de la session TAP empêche la livraison et rétablit le budget client ordinaire malgré le voisin appris. Le test KVP4 sur deux connexions TLS réelles en boucle vérifie le transit dans les deux sens avec une politique signée et l’option présente. Le contenu signé du grant garde la route et les DNS attendus. L’auteur .NET vérifie la sérialisation des deux formes JSON, l’absence du champ au défaut, le rejet d’un plafond numérique sous forme de chaîne et la classification du delta comme publication réseau L3.

## Vérification utilisable en recette

Le serveur attesté 1.0.75 vient de `373aceea`, base antérieure à l’option. Il peut fournir le témoin ordinaire. Appliquer le changement avec moteur et auteur de politique compatibles sur le futur serveur signé. Le client 1.0.27 vient de la même base. Le vérificateur de grant extrait de ses charges utiles hôte et service porte le même SHA-256 `E18AE54051518C441F9E7364CAB18D2756BD468C8966489852F2C439ED8F360F`. Il accepte l’enveloppe émise par la fixture TLS du nouveau serveur, avec le schéma V2, le /32 et zéro domaine DNS. Une admission avec nonce différent est refusée. Après publication, relire révision et empreinte appliquées, exporter et approuver au besoin le profil de la révision courante, puis obtenir un nouveau grant à ON. La compatibilité de fil est observée localement. Le cycle natif Wintun et le débit du couple restent à observer par Maxwell.

Sur la cellule déjà attribuée, reprendre la mesure par émetteur avec MTU, durée, outil et charge identiques. Mesurer l’ordinaire sur ce même serveur, activer explicitement les deux plafonds dans une publication signée, puis retirer l’annotation et observer la révision suivante. Relever les débits récepteurs à 4 et 16 Mbit/s UDP, les compteurs de refus, la route hors droit et le témoin L2, puis le TCP à un flux si les fenêtres sont disponibles. La nouvelle politique conserve les routes et le DNS existants. La fixture retient les routes seules. Aucun résultat de performance natif du nouveau serveur n’est encore établi.
