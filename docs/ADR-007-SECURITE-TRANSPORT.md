# ADR-007 — Sécurité des politiques et mesures du transport

Statut : **prototype LAB_ONLY**, aucune activation serveur par cette ADR.

## Politique signée

`kvp-policy` vérifie les octets JSON avec Ed25519 (`ring`) avant désérialisation stricte. Le document v2 limite les tailles, porte une organisation, une révision croissante, une période de validité, des plafonds et une liste de révocations. Organisation et clé de vérification doivent provenir d'une configuration locale de confiance ; l'identité du client doit provenir de la session authentifiée. Le contrôle de révocation et d'expiration doit être répété à l'admission. L'horloge est fournie par l'appelant et doit être fiable.

L'interface `RevisionStore` exige une comparaison et écriture atomiques et persistantes, avec refus si le stockage échoue. `LabRevisionStore` est volatile : après redémarrage il ne protège pas contre le rejeu et ne convient qu'aux tests. Un déploiement nécessitera stockage durable protégé, rotation de clés, autorité et révocation de certificats, validation et fermeture des sessions existantes après changement ou expiration de politique, ainsi qu'une stratégie de reprise atomique en cas de panne entre persistance et activation. Les quotas sont validés dans le document ; leur application effective relève du serveur. Le serveur actuel utilise encore son schéma v1 indépendant : cette crate n'est pas intégrée et ne le sécurise donc pas.

## Voisinage et MTU

Le cache de voisins du routeur est borné, isolé par interface et expirant, et refuse un retour en arrière de l'horloge. Il n'analyse ni n'émet de trames ARP ; son appelant doit valider la réponse sollicitée, l'association authentifiée et l'adresse sur le lien. Le routage IPv4 existant refuse les paquets trop grands ; aucune fragmentation ni génération ICMP n'est actuellement assurée. Il ne faut pas interpréter ces tests comme une résolution ARP ou un ping entre systèmes.

## Plan de comparaison QUIC, à exécuter en laboratoire isolé

Conserver les flux fiables existants tant que la comparaison n'est pas démontrée ; DATAGRAM, négociation, fragmentation et réassemblage ne sont pas implémentés. Préparer deux processus ou VM autorisées sur réseau dédié, sans route vers la production. Mesurer séparément flux et futur prototype DATAGRAM aux mêmes charges : tailles Ethernet 64, 576, 1280, 1500 octets et limite PMTU observée ; pertes 0, 1 et 5 %, rafales, duplication, réordonnancement et RTT variables. Pour chaque cas relever taille et durée, nombre envoyé/reçu/perdu/dupliqué, latence p50/p95/p99, débit utile, mémoire maximale, CPU et temps de reprise. Vérifier refus des tailles excessives, dépassement de quota, expiration de réassemblage éventuel, absence d'injection inter-organisation et nettoyage à la déconnexion. Enregistrer commandes, environnement, nombre de répétitions et incertitude ; ne journaliser ni secrets ni contenu des trames. Les valeurs ci-dessus sont des scénarios proposés, pas des résultats. Ne pas modifier les interfaces ou la configuration des réseaux réels.
