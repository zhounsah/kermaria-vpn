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
