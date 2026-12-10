# P7 — autorité HA et transport de preuve sur Windows

Le 10 décembre 2026 à 22 h 35, les lectures Hyper‑V par Kerberos retrouvent les deux invités historiques Speed8 à l’arrêt sur SRV‑01. Le commutateur privé attendu `KVP-SPEED8`, GUID `610823e6-33aa-49dd-9772-bb9251439b64`, est absent. Les deux cartes affichent l’état logique connecté sans commutateur ni GUID résolu. Sur SRV‑03, `Kermaria-IPsec-Witness` est en marche sur un réseau externe. La preuve historique porte sur Corosync et qdevice. Elle ne démontre aucun embargo Windows jusqu’à réconciliation. [Raccordements, sorties et verdicts](NATIF.json) · [Rôle historique du témoin](../ipsec-ha-20261123/PREPARATION.md)

## Sous-partie native sur RDC‑07

Les essais ciblés du commit `dc6ae270` ont abouti avec le code 0, sur des journaux, fichiers et adresses de boucle locale de fixture.

| Contrôle | Constat |
| --- | --- |
| Acquisition après preuve signée | Le journal n’accepte que le reçu RSA‑PSS lié au rôle et au défi attendu. Les refus sur rejeu, expiration et mauvais périmètre, la réautorisation à la même époque et l’indépendance Configuration/VIP passent. |
| Interruption du détenteur | Un processus Windows de fixture est arrêté après journalisation. Le journal est préservé. Le successeur atteint l’époque 2 et peut écrire après observation du seul signal d’exclusion fourni par la fixture. La mesure de 115 ms couvre cette partie du scénario local. |
| Réplication de configuration | L’historique, les comparaisons de révision et les refus sur divergence ou falsification passent sur fichiers de fixture. |
| Transport de preuve | 26 contrôles passent, dont un échange TLS en boucle locale qui rejette réellement un serveur épinglé dont la chaîne est non fiable. |

**P7 reste partiel.** Il manque un banc Windows attribué sur un transport privé intact, avec un témoin habilité à garantir l’embargo réel. Les observations sont circonscrites aux composants exercés. Aucun invité, commutateur, service VPN ou règle réseau n’a été démarré ou modifié par ce lot.

## Coordination P1 et P5

P1 conserve le trio privé SRV2, clone TAP et pair. Sa remise exige une unité signée effectivement admise et son retour. Le refus de revue native reste documenté et n’a pas été rejoué. [Revue froide et restitution](../qualification-infra-20261210/REVUE-FROIDE.md)

La fenêtre P5 demandée pour DEV2, le pair et les deux clients représente 8 Gio maximum supplémentaires. À 22 h 37 min 46 s, SRV‑01 utilise 10 Gio et réserve une enveloppe maximale de 20 Gio pour les invités déjà actifs. Ouvrir les quatre invités porterait l’enveloppe à 28 Gio. Aucune réservation ni opération sur ces quatre VM n’a été engagée.

Après libération par les deux leads et confirmation de l’état hors réseau et sans tâche Hyper‑V en cours, MSI-FRESH a été arrêté normalement à 22 h 41 min 58 s Paris. Ses 11 checkpoints et le même disque différentiel et parent sont relus. Sur SRV‑01, 8 Gio alloués et 16 Gio d’enveloppe active laissent exactement 8 Gio pour P5. Les quatre invités P5 restent `Off`. Turing confirme l’absence de preuve neuve d’admission et de démarrage habilité de DEV2 et a annulé le créneau. [Arrêt et budget P5](../qualification-infra-20261210/p5-msi-fresh-off-2241.json)

## Frontal TCP et perte du permis

L’essai ciblé `--ha-role-evidence` a abouti sur Windows en boucle locale au commit `54a2566b`. Il vérifie le mTLS et le refus d’un certificat client révoqué à l’aide d’une CRL de test signée et vérifiée en ligne. Le frontal reste en veille sans permis, transmet réellement des octets sous permis, ferme les flux à sa révocation et se remet à écouter après une nouvelle activation. L’attribution VIP et les effets d’exclusion utilisent les fixtures du scénario. [Sortie et commande](FRONTAL-NATIF.json)

## Rétablissement de Speed8 et prévol coopératif

Après restitution de CLI‑MSI, le commutateur `KVP-SPEED8` a été remis en mode `Private` sur SRV‑01 à 23 h 00. Son nouveau GUID est `76a538b7-e6b0-4a7c-aefa-12283e8cce68`. Les deux seules cartes sont celles des invités historiques. Leurs identités, MAC, VLAN non tagué et checkpoints concordent. Les 8 vCPU hérités par invité ont été conservés selon l’arbitrage. Le duo représente 8 Gio maximum, dans une enveloppe totale de 24 Gio pour le créneau.

L’archive coopérative historique et ses deux exécutables correspondent aux empreintes du passage attesté. Le lanceur préparé depuis les sources versionnées utilise Kerberos vers l’hôte, les références PowerShell Direct en mémoire et le GUID restauré. Le passage unique `0178211c-e12f-45ab-bef5-a3c9d7614b0e` confirme l’accès au client `KVP-SPEED8-CLI` et son IPv4 de contrôle `198.18.90.2/30`. Le premier accès au gateway `KVP-NATIVE-WIN-GW-20261110` est refusé avec « Les informations d’identification ne sont pas valides ». Le lanceur s’arrête au prévol, avant dépôt de fixture et lancement du service. Les deux invités sont relus `Off` à 23 h 06 avec leurs checkpoints intacts. Le commutateur privé reste prêt. Pour reprendre, une référence DPAPI opérateur valide du compte existant sur le gateway exact doit être fournie. [Reçu du passage et de la restitution](SPEED8-NATIF.json)
