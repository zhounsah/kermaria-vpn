# ADR-006 — Flux QUIC fiable et datagrammes pour Ethernet

**Statut : étude, aucune migration de transport décidée.** Le service utilise un flux QUIC bidirectionnel fiable et ordonné par session. Les campagnes de laboratoire et leurs limites sont décrites ci-dessous.

Mise à jour phase 3 : [deux VM Linux](../lab/evidence/phase3-qemu-two-vms/README.md) ont échangé ARP et ICMP sur TAP via ce flux QUIC, avec 3/3 pings dans chaque sens. Cet essai sans perte induite ne compare pas Streams et DATAGRAM et ne mesure pas le PMTU. Un keepalive QUIC de cinq secondes a été ajouté après cette campagne et testé par une inactivité de 35 secondes.

## Observation du prototype

Les trames sont préfixées par leur longueur puis écrites séquentiellement dans un seul flux. QUIC retransmet les données de flux perdues et les restitue en ordre. La livraison d'une trame ultérieure peut donc attendre la réparation d'une perte antérieure sur ce même flux. Ce comportement peut augmenter la latence de trafic IP indépendant ; l'ampleur reste à mesurer en laboratoire. Le cadrage applicatif limite les trames à 1522 octets, ce qui ne détermine pas la taille des paquets UDP transmis par QUIC.

Un flux fiable simplifie le premier service serveur, mais la sémantique Ethernet accepte déjà des pertes et les protocoles IP/transport gèrent souvent leur propre reprise. Une retransmission du tunnel peut prolonger la durée de vie d'une trame devenue inutile. Il ne faut pas déduire de cette analyse qu'un mode datagramme sera toujours plus rapide ou plus fiable : il devra être comparé dans les mêmes conditions.

## Option QUIC DATAGRAM

L'extension [RFC 9221](https://www.rfc-editor.org/rfc/rfc9221) transporte des données chiffrées dans la même connexion QUIC, sans retransmission ni ordre de livraison au niveau du datagramme. Son support est négocié ; l'émetteur doit respecter la limite annoncée par le récepteur. Le datagramme reste soumis au contrôle de congestion, mais ne dispose pas du contrôle de flux des streams. Le maximum utilisable peut être inférieur à la limite QUIC à cause du MTU du chemin, et un DATAGRAM QUIC ne peut pas être fragmenté par QUIC. Le [RFC 9000](https://www.rfc-editor.org/rfc/rfc9000#section-14) impose qu'un chemin QUIC puisse transporter au moins 1200 octets de charge UDP ; cela ne suffit pas à garantir qu'une trame Ethernet de 1500 octets de charge utile entre dans un datagramme.

Un passage aux datagrammes exigerait un nouveau protocole de données versionné : identité de flux/port décidée par le serveur, type et taille de trame, numéro de message, index et nombre de fragments, bornes de réassemblage, expiration et compteurs de rejet. Ces champs ne constituent pas une protection cryptographique supplémentaire ; QUIC conserve cette responsabilité. Les tailles et limites proposées devront être évaluées à partir du MTU observé et de tests offensifs, avant d'être figées. En l'absence de datagrammes négociés, le protocole doit choisir explicitement entre refus et repli documenté, sans downgrade silencieux.

## Plan de mesure en laboratoire isolé

1. Mesurer le flux actuel avec trames de 64, 512, 1200 et 1518 octets, une puis plusieurs sessions : latence aller-retour p50/p95/p99, débit utile, mémoire, CPU, retransmissions QUIC et taille des paquets UDP. Distinguer trafic de boucle locale et trafic inter-VM.
2. Interposer un relais UDP **uniquement dans un réseau de VM isolé** pour 0 %, 1 % et 5 % de perte et pour réordonnancement/délai ; comparer latence de trames successives, délai de récupération et débit. Vérifier aussi la fermeture puis reconnexion. Aucun tel essai n'est exécuté dans cette phase.
3. Prototyper le mode datagramme dans un format versionné distinct ; tester refus de négociation, seuils de taille, doublons, fragments manquants, ordre inversé, saturation mémoire et expiration. Exiger des quotas par session et par organisation avant exposition réseau.
4. Comparer les deux modes sur ARP, ICMP, TCP et UDP transportés par les vNIC de deux VM. Les résultats doivent inclure captures, paramètres de VM et versions des binaires. Tant que le pilote n'est pas installé dans ces VM avec autorisation, cette preuve reste indisponible.

## Décision provisoire

Conserver le flux fiable pour le service `LAB_ONLY` de cette phase. Préparer une interface interne de transport de trames qui permettra un mode datagramme ultérieur, sans confondre le résultat multiprocessus sur loopback avec un VPN Ethernet entre deux machines. Aucun changement de MTU d'une interface système n'est effectué par cette étude.

## Phase 4 — prototype distinct et mesure locale

Le module expérimental `datagram` n'est pas branché au serveur ni au client TAP. Il utilise la même connexion QUIC mTLS déjà autorisée et négocie explicitement le marqueur `KVD1` sur le flux ; un pair qui parle le flux Ethernet ordinaire est refusé, sans repli. Le format de chaque datagramme comporte `KVD1`, un identifiant 64 bits par session, une longueur de trame et un offset. La limite `max_datagram_size` annoncée par Quinn pilote la découpe. Une modification de limite ou un échec d'envoi peut faire perdre une trame complète : aucune retransmission applicative n'est effectuée.

Le réassemblage limite chaque session à 32 trames incomplètes de 1 522 octets et expire une trame deux secondes après son premier fragment. Il valide tailles, offset et chevauchements, accepte les doublons identiques, refuse les collisions, et garde les 64 derniers identifiants complets pour éviter une duplication récente. Ce cache borné n'est pas une protection anti-rejeu durable ; les quotas globaux par organisation, compteurs opérationnels, gestion de saturation et résistance à un trafic hostile restent à construire avant intégration. Les délais sont évalués à la réception d'un fragment ou par un appel explicite ; l'allocation reste bornée en l'absence de trafic. Aucun mécanisme cryptographique n'est ajouté à QUIC.

Les tests couvrent la négociation refusée avec un pair Streams, un échange QUIC bidirectionnel fragmenté, les fragments inversés, doublons, conflit, saturation et expiration d'un fragment manquant. Il ne s'agit pas d'un essai de perte UDP sur un lien QUIC réel.

Le script [benchmark-transport-loopback.sh](../lab/linux/benchmark-transport-loopback.sh) exécute 500 allers-retours séquentiels de trames 64, 512, 1200 et 1518 octets, pour chaque mode sur 127.0.0.1. Il écrit RTT p50/p95/p99 et débit utile de ce scénario ; `/usr/bin/time -v` rapporte CPU et mémoire de l'ensemble `cargo test`, pas par mode. La compilation debug est réalisée avant chronométrage. Exemple :

```sh
KVP_BENCH_ROUNDS=500 bash lab/linux/benchmark-transport-loopback.sh lab/evidence/mon-essai
```

Les [résultats WSL](../lab/evidence/phase4-transport-loopback/results.txt), [versions et empreintes](../lab/evidence/phase4-transport-loopback/environment.txt), et [ressources](../lab/evidence/phase4-transport-loopback/resources.txt) constituent une mesure locale unique et sans perte induite. Le débit observé en attente séquentielle n'est pas un débit maximal ; l'ordre fixe des modes, la charge de l'hôte et le binaire debug limitent toute comparaison. Aucun verdict de performance n'en découle.

Restent à réaliser : tests dans deux VM, charge concurrente, CPU/mémoire séparés par processus, captures prouvant le réordonnancement et le PMTU effectif, reconnexion automatique, répétitions avec intervalles de confiance et comparaison dans des conditions identiques. Le transport de service reste Streams.


### Perturbations et rafale locales complémentaires

Le [banc netem](../lab/linux/benchmark-transport-netem.sh) crée pour chaque profil un namespace réseau éphémère et n'active que son interface `lo` : aucun réglage de l'interface hôte. Il teste sans perte, perte 1 %, perte 5 %, délai 5 ms ± 1 ms avec réordonnancement configuré à 25 %, et MTU de `lo` réduit à 1280 octets. Les sorties, paramètres, compteurs `tc`, limites et codes de retour sont [archivés](../lab/evidence/phase4-transport-netem/README.md). Sous perte 5 %, le compteur netem relève 55 paquets éliminés sur 1 522 ; les 200 allers-retours Streams réussissent et 15 réponses DATAGRAM manquent parmi 200. Il s'agit d'un seul essai séquentiel de 50 par taille et mode, avec délais DATAGRAM de 300 ms ; les p95/p99 excluent les réponses absentes. Les pertes ne sont pas imposées aux mêmes paquets ni aux mêmes instants pour chaque mode. Le profil à 25 % configure le réordonnancement : sans capture ni analyse de séquence de paquets, il ne prouve pas combien de paquets ont changé d'ordre. Un MTU local à 1280 ne prouve pas un PMTU inter-VM.

Un [banc de rafale](../lab/linux/benchmark-transport-saturation.sh) envoie 10 000 trames de 1 518 octets sans attendre de réponse applicative, dans un namespace réseau isolé. Il mesure les appels d'envoi acceptés et les trames reçues, pas une vitesse maximale comparable : les appels DATAGRAM sont synchrones et ne cèdent pas la tâche au récepteur avant la fin de la rafale, alors que les écritures de flux peuvent attendre. Les résultats [archivés](../lab/evidence/phase4-transport-saturation/README.md) permettent d'observer une saturation des files, sans établir de valeur de dimensionnement. Un test crée deux connexions Streams successives après fermeture forcée ; il démontre une reconnexion explicite, pas une reprise automatique ni une panne réseau.

## Phase 5 — comparaison dans deux VM et échec MTU

Une [campagne reproductible entre deux VM Linux isolées](../lab/evidence/phase5-transport-two-vm-validated/README.md) compare Streams et `KVD1` au travers de deux TAP, avec ICMP, TCP et UDP réels, perte 0/1/5 %, CPU/RSS et un MTU de contrôle de 1 280 octets. Le banc expérimental point à point utilise mTLS mais ne passe pas par le serveur Kermaria ni sa politique v2 ; il n'établit donc pas un résultat de bout en bout du moteur de service. Les deux modes récupèrent après une courte coupure, puis se reconnectent après redémarrage manuel. Aucune reprise automatique n'est démontrée.

**Le profil DATAGRAM à MTU 1 280 échoue pour TCP** : 1 024 octets reçus sur 2 Mio, après une réduction de MTU à chaud. La [répétition avec captures](../lab/evidence/phase5-transport-mtu1280-retest/README.md) reproduit l'échec et montre 17 paquets UDP IPv4 plus grands que 1 280 avec DF et 17 réponses ICMP annonçant ce MTU. Les charges chiffrées ne permettent pas de déterminer précisément le rôle de la fragmentation applicative KVD1 et de l'adaptation de PMTU QUIC. Diagnostiquer et corriger cet échec avant toute intégration ; ne pas utiliser ce banc pour choisir un mode commercial.

Les résultats sont une série unique en ordre fixe, avec seulement 20 pings par profil ; les centiles extrêmes et les débits ne sont pas statistiquement représentatifs. Les pertes `netem` ne touchent pas les mêmes paquets pour les deux modes ; le nombre d'UDP reçus n'établit pas l'unicité. Les captures manuelles ajoutent de la charge. Une campagne indépendante sur le service complet, une analyse des délais et du PMTU ainsi que des répétitions restent nécessaires. **Le service opérationnel conserve Streams.**


## Phase 6 — diagnostic de la baisse de MTU à chaud

La [répétition instrumentée](../lab/evidence/phase6-datagram-diagnostic/README.md) reproduit le TCP bloqué et enregistre, côté émetteur, un PMTU Quinn de **1 452 octets de charge UDP**, un maximum DATAGRAM de **1 414 octets**, puis 30 paquets déclarés perdus. Le détecteur de trou noir reste à zéro pendant le transfert TCP puis passe à un et le PMTU revient à 1 200, trop tard pour ce transfert. Le PCAP de contrôle observe 18 unités IPv4 UDP DF dépassant 1 280 et autant de réponses ICMP fragmentation nécessaire ; les unités de capture TAP peuvent être agrégées par offload et ne prouvent pas chacune une taille sur le fil. KVD1 a découpé selon la limite fournie par Quinn : le phénomène établi est une estimation de chemin périmée après baisse du MTU et sa détection tardive dans ce scénario, pas un dépassement prouvé de la limite KVD1. Le contenu QUIC chiffré ne permet pas de lier chaque trame à un paquet précis.

Ces compteurs sont des instantanés locaux toutes les deux secondes, sans contenu de trame ; `sent_fragments` compte les appels acceptés par Quinn, pas les livraisons. [Quinn 0.11.12](https://docs.rs/quinn/0.11.12/quinn/struct.Connection.html#method.send_datagram) précise que l'envoi est non fiable et peut évincer des datagrammes en attente ; sa [configuration de transport](https://docs.rs/quinn/0.11.12/quinn/struct.TransportConfig.html#method.mtu_discovery_config) décrit la découverte et la limitation configurable du PMTU. La source verrouillée `quinn-proto 0.11.19` utilise une heuristique de détection sur plusieurs rafales de perte. Aucun plafond imposé à l'insu de l'opérateur ne serait une correction générale de la variation de chemin. **Aucune correction générale ni bascule DATAGRAM ne sont revendiquées** ; il faut concevoir une stratégie explicite de PMTU/reprise, la valider avec pertes et variations, puis la tester sur le service complet. Streams reste le mode opérationnel.

### Contournement explicite pour un chemin de laboratoire connu

Le banc accepte désormais `KVP_LAB_PATH_MTU` explicitement, entre 1280 et 1500. Il fixe avant connexion la charge UDP Quinn à cette valeur moins 48 octets (IPv6 + UDP) et désactive explicitement la découverte PMTU ; il émet un événement structuré avec ces paramètres. Ce choix est un compromis de laboratoire pour un chemin dont la borne minimale est connue et comprend toutes les encapsulations ; il ne détecte pas une baisse imprévue sous la borne déclarée. Il ne modifie ni la configuration QUIC par défaut ni le serveur.

Deux essais indépendants avec MTU déclaré 1280 ont reçu 2 Mio TCP avec sortie 0 et 20/20 ICMP : [baisse 1500→1280 après connexion](../lab/evidence/phase6-datagram-fixed-mtu/README.md) et [chemin initialement à 1280](../lab/evidence/phase6-datagram-fixed-mtu-initial/README.md). Les instantanés montrent une charge UDP Quinn de 1232 et un maximum KVD1 de 1194 ; les PCAP TAP ne suffisent pas à prouver la taille des paquets sur le fil à cause des offloads. Une [matrice complémentaire](../lab/evidence/phase6-datagram-matrix/README.md) présente 12 profils, mais ses sessions sont séquentielles et héritent du PMTU. Ces essais isolés n'établissent pas une stratégie générale de PMTU WAN, de reprise ni une qualification pour intégration.

Deux sessions neuves supplémentaires à MTU initial et déclaré 1280 ont été soumises à [1 %](../lab/evidence/phase6-datagram-fixed-loss1/README.md) et [5 % de perte](../lab/evidence/phase6-datagram-fixed-loss5/README.md). TCP a livré 2 Mio dans chaque cas ; ICMP 20/20 puis 18/20 et UDP 493/500 puis 480/500. Il s'agit de passages uniques, sans garantie d'unicité UDP ni qualification WAN. La baisse sous le MTU déclaré et la reprise automatique restent non testées.
