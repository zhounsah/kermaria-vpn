# Reprise native du retrait ciblé et du retour TCP

**Périmètre**. Banc Windows privé MSI-FRESH et Speed8, TAP 9.27, serveur 1.0.71 comme témoin, client 1.0.23. Les sauvegardes des sorties et journaux restent dans le dossier privé de la reprise.

## Retrait ciblé

La reproduction sur 1.0.71 part de deux sessions L2 Password. La publication r3 retire le port du compte B et l’application confirme la bonne empreinte. Le PID moteur passe de 2044 à 5196 et les deux sessions disparaissent. Le comportement concorde avec le chemin du worker de droits locaux, qui appelait la transition Windows avec arrêt et démarrage du service même pour ce retrait. Le moteur vidait également toutes les sessions pour une modification autre qu’un renouvellement à droits identiques. [Reproduction et empreintes](reference-native-1071.json)

Le parcours local reconnaît un retrait atomique d’un compte Password L2 lorsque la publication conserve tous les autres droits, segments, routes et quotas. L’hôte conserve le contrôle d’empreinte et le verrou de configuration pendant le démarrage vérifié du moteur. La transition écrite reprend les fichiers de configuration et marqueurs du produit. Le moteur n’accepte que les pointeurs de publication enregistrés par la transaction protégée, pour un successeur signé de la même autorité qui correspond au checkpoint précédent et au journal anti-rejeu verrouillé. La garde à dépositaire indépendant conserve son fonctionnement. Le moteur retire le port et les règles qui le concernent. Les générations, files et budgets des autres ports restent en place. Les admissions en cours vérifient encore la révision active, et les trames du port retiré encore en attente sont rejetées.

La non-régression à trois sessions TLS vérifie les générations de deux témoins et le trafic après retrait dans les deux sens. La nouvelle demande du compte retiré est refusée par le moteur avec les mêmes identifiants, alors que le courtier de fixture les accepte encore. Le test utilise des sockets TCP et le moteur commercial. Il exerce l’application de la publication et le fabric, indépendamment de Windows Installer et du TAP.

## Retour TCP et plafond de trames

Le lanceur historique lançait les deux sens depuis le même initiateur, avec le mode retour iperf. Les essais échouaient à la fin de certaines fenêtres de retour. La preuve précédente du candidat 1.0.71 contenait 1 460 octets sur 6 983 annoncés lors de la lecture du résultat JSON. Le diagnostic sans sortie serveur optionnelle avait encore dépassé le délai. Le lanceur permet désormais de choisir explicitement un sens. Deux essais indépendants ont été lancés en mode aller, depuis chaque émetteur vers le récepteur TAP opposé, avec le même iperf 3.22 vérifié et des routes source attestées.

| Émetteur vers récepteur | TCP utile à un flux, 10 s | UDP offert à 4 Mbit/s | UDP offert à 16 Mbit/s |
| --- | ---: | ---: | ---: |
| B vers A | 9,98 Mbit/s | 4,01 Mbit/s, 0 % perdu | 9,14 Mbit/s, 40,25 % perdu |
| A vers B | 9,98 Mbit/s | 4,00 Mbit/s, 0 % perdu | 9,36 Mbit/s, 40,17 % perdu |

Les deux fenêtres TCP sont complètes. Ce rejeu écarte une absence de transfert dans le sens retour. La cause interne de la lecture courte dans le portage iperf reste indéterminée. Le hub a compté 7 232 puis 7 452 trames limitées autour des mesures. Le port ordinaire est borné à 1 000 trames par fenêtre d’une seconde. À 1 200 octets de charge UDP, cela donne 9,6 Mbit/s avant les autres trames. Les valeurs observées à 16 Mbit/s et les compteurs concordent avec ce contrôle. À quatre Mbit/s, les deux fenêtres passent sans perte. Le chemin entre TAP ne traverse aucun pont physique et reste hors du quota unicast opt-in du pont. La limite du produit et les erreurs de contrôle du harnais sont suivies séparément. [Fenêtres et compteurs](reference-native-1071.json)


## Rejeu sur le MSI serveur 1.0.72

Le candidat serveur provient du commit 3f7cb941. Authenticode, chaîne en ligne et 2 396 associations ID/chemin/SHA-256 du cabinet passent. La mise à niveau 1.0.71 vers 1.0.72 rend 0 sur MSI-FRESH. Les deux clients 1.0.23 sont conservés. [Reçu du candidat installé](candidat-native-1072.json)

Après publication de r4, les deux sessions Password L2 passent un échange bidirectionnel de 1 Mio avec les empreintes attendues. La publication r5 retire le compte B. Le moteur reste au PID 5744. Le témoin conserve le même identifiant de génération et le même quadruplet TCP. Une nouvelle demande de B échoue, son TAP reste indisponible et le moteur ne compte que le témoin. Après OFF, le moteur compte zéro session. Le refus d’export L3 au compte limité au L2 a aussi été vérifié avec HTTP 409. [Reçu natif et lectures du moteur](candidat-native-1072.json)

Le trafic entre témoins après retrait est vérifié par le test commercial à trois sessions TLS. Dans le duo Windows, le trafic est vérifié avant le retrait, puis la continuité est établie par le PID, la génération et le socket du témoin. Le correctif couvre le retrait d’un port Password L2 local quand la publication préserve le reste du fabric. Les autres transitions gardent leur parcours existant.

Le moteur a été redémarré séparément après OFF sur le banc. Le nouveau PID a rechargé la même r5 et la même empreinte, avec zéro session. Les deux VM ont retrouvé leurs points d’origine à l’arrêt. La réserve LAB est revenue de 20 à 12 Gio sur un plafond de 24 Gio. Les quatre journaux Windows Installer ont été archivés et leurs empreintes vérifiées avant restitution. [Redémarrage et restitution](restitution.json)

Commandes de vérification des sources et mesures. La suite Rust contient le scénario signed_local_withdrawal_preserves_live_witness_traffic_and_refuses_readmission, les tests du journal de politique et les tests TLS. Les builds .NET du contrôle et de l’hôte passent avec les avertissements traités en erreurs. Les 50 contrôles de transition et de reprise passent. L’agrégateur Python a validé les métadonnées et les résultats iperf bruts des deux orientations.
