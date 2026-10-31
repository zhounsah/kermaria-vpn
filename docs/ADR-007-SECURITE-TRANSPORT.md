# ADR-007 — Sécurité des politiques et mesures du transport

Statut : **politique v2 active dans le serveur Linux LAB_ONLY**, 31 octobre 2026. Aucun déploiement de production ou portage Windows validé.

## Politique signée

`kvp-policy` vérifie les octets JSON avec Ed25519 (`ring`) avant désérialisation stricte. Le document v2 limite les tailles, porte une organisation, une révision croissante, une période de validité, des plafonds, les liaisons certificat/hub/port/VLAN/MAC et les ACL, ainsi qu'une liste de révocations par empreinte du certificat DER. L'organisation et la clé de vérification proviennent de la configuration locale explicite ; l'identité du client provient de la session mTLS. La politique v2 est désormais chargée par `kvp-server-lab`, qui refuse les associations croisées et ferme les sessions lors d'une révision acceptée ou de l'expiration. Les tests de processus vérifient également la révocation d'un client connecté et l'isolation inter-organisations.

Le `RevisionStore` local exige un chemin persistant explicite, verrouille le journal sous Unix et synchronise fichier et répertoire. Il accepte au redémarrage la même révision seulement si les octets signés sont identiques ; il refuse révision inférieure, révision égale modifiée, journal corrompu et échec de stockage. La source de politique est relue pendant le service ; les sessions actives sont fermées à chaque politique acceptée, ce qui privilégie la sûreté à la continuité. Ce journal n'est pas protégé contre la suppression ou la restauration par un administrateur privilégié. Une horloge fiable, une protection du répertoire, la rotation des clés et certificats, une politique de reprise et un stockage Windows qualifié restent nécessaires avant usage réel. Le serveur refuse actuellement ce stockage sous Windows.

## Voisinage et MTU

Le cache de voisins du routeur est borné, isolé par interface et expirant, et refuse un retour en arrière de l'horloge. Il n'analyse ni n'émet de trames ARP ; son appelant doit valider la réponse sollicitée, l'association authentifiée et l'adresse sur le lien. Le routage IPv4 existant refuse les paquets trop grands ; aucune fragmentation ni génération ICMP n'est actuellement assurée. Il ne faut pas interpréter ces tests comme une résolution ARP ou un ping entre systèmes.

## Plan de comparaison QUIC, à exécuter en laboratoire isolé

Le prototype `KVD1` négocie explicitement DATAGRAM et borne fragmentation/réassemblage ; il reste séparé du serveur et du client TAP. Les bancs loopback et netem isolés mesurent flux et DATAGRAM à 64, 512, 1200 et 1518 octets, avec profils 0/1/5 % de pertes, réordonnancement configuré et MTU 1280, ainsi qu'une rafale de 10 000 trames. Voir [ADR-006](ADR-006-QUIC-FLUX-DATAGRAMMES.md) et les preuves sous `lab/evidence/phase4-transport-*`. Les essais ne démontrent ni PMTU inter-VM, ni ordre effectif des paquets, ni supériorité générale ; le service Linux à deux VM conserve les Streams. Avant un choix de transport, répéter sur des charges et chemins comparables avec pertes, duplication, RTT, CPU, mémoire et isolation inter-organisations mesurés de bout en bout.
