# Pont Npcap physique · préparation pour Maxwell · 12 décembre 2026

## État et limites

Base examinée `65610a538dbc7a283a2f7b36c0a36b0e427e74ec`, worktree `codex/vpn1212-frank-npcap`. Relecture de `crates/kvp-server/src/ethernet_bridge.rs`, du dispatcher et du switch, des politiques de quota et des preuves [Robert](../robert/README.md), [trunk P4](../../ssl-p4-ipv6-20261210/RELEVE.md), [quota du pont](../../ssl-p1-performance-20261210/QUOTA-PONT-UNICAST-20261211.md), [quota sujet](../../ssl-p1-performance-20261210/QUOTA-SUJET-UNICAST-20261211.md) et [files](PORTS-FILES.md). Aucun changement produit : aucun écart de ce périmètre n'a été établi avec une fixture justifiant un correctif. Le dispatcher peut réinjecter par un routeur entre hubs ; interdire systématiquement une origine d'un autre hub à l'injection changerait ce contrat.

Les anciens résultats de Robert sont des mesures locales de référence, et non une preuve du pont physique. Le trunk de 1 518 octets a été vérifié en fixture jusqu'aux files ; la capture et l'injection réelles sur carte physique restent à démontrer. Aucun banc, route, service, réseau AD ou interface physique n'a été consulté ni modifié pendant cette préparation. Le MCP d'infrastructure n'a pas été consulté en raison de l'interdiction expresse d'accès infrastructure du mandat.

## Prévol à faire par Maxwell dans une fenêtre distinctement autorisée

1. Obtenir l'attribution nominative du serveur, du client L2, d'un pair LAN, d'un moyen d'observer le fil physique, du port et des VLAN de test, des plages de charge et du retour arrière ; consigner opérateur, fenêtre, topologie, points d'arrêt et sauvegardes. Ne jamais supposer que le banc ou une autorisation historique sont encore disponibles. Ne rien lancer sans ce périmètre et sans retour crédible.
2. Identifier par GUID et port physique la seule carte Npcap visée, le TAP client et l'interface du pair ; identifier le commutateur et ses ports attribués. Relever états initiaux, routes effectives, VLAN, MTU, offloads, versions et empreintes des MSI et exécutables, version/signature Npcap et TAP, processus et heures de début. Vérifier la chaîne de confiance dans le contexte effectif, Secure Boot et HVCI selon les critères du banc. Ne pas modifier les offloads pour faire réussir l'essai ; un changement autorisé exige une expérience distincte et une restitution vérifiée.
3. Via le parcours d'administration autorisé, préparer uniquement des objets de fixture et leurs droits : organisation/hub, clients L2, pont vers la carte attestée, VLAN/ACL et politiques signées. Relever la révision, la validité, les quotas demandés et **l'état réellement chargé par le moteur**, son PID/démarrage, la génération des sessions et l'état `open` du pont. Confirmer la route source TAP et l'absence de session parasite ; le réseau attribué fournit ses propres services IP. Arrêter si les identités, le parcours, la signature ou l'état ne correspondent pas.
4. Préparer une observation indépendante de la liaison physique serveur–commutateur, dans les deux sens, par TAP matériel ou miroir dûment attribué et capable de préserver les tags. Démontrer au préalable que le point de mesure conserve les tags et l'orientation : certains pilotes ou miroirs les retirent. Une capture sur la seule pile de la carte, une représentation d'offload ou une file moteur ne prouve pas qu'une trame taggée a parcouru le fil. Conserver métadonnées, horloges, pertes de capture et empreinte de la trace privée ; expurger avant partage.

## Circuit et assertions

| Cas | Stimulus et observations nécessaires | Verdict attendu |
| --- | --- | --- |
| Access | Pont access sur le VLAN attribué ; client L2 access et pair LAN de ce VLAN. Marquer chaque échange par une séquence unique. Observer client → pont → pair puis pair → pont → client et les octets au destinataire. | Trames non taggées sur le port physique access, communication bidirectionnelle ; le trafic d'un autre VLAN et d'un client/hub interdit ne parvient pas au destinataire. |
| Trunk | Sur le port physique attribué, activer explicitement un trunk signé avec deux VLAN autorisés et, pour le premier passage, aucun VLAN natif. Associer un client access et un pair distinct à chaque VLAN. Envoyer une séquence unique dans chaque sens sur chaque VLAN. | Sur le fil, présence de l'en-tête 802.1Q `0x8100` et du VID attendu pour chaque sens ; chaque accès reçoit sa trame sans tag et les charges arrivent uniquement au bon VLAN. Corréler horodatage, sens, MAC de fixture et charge avec les deux récepteurs. |
| Refus trunk | Injecter seulement depuis un générateur de fixture attribué une trame avec VID hors liste et, sans VLAN natif, une trame non taggée ; tenter aussi l'accès croisé entre les deux VLAN et depuis un client non autorisé. | Aucun destinataire interdit ne reçoit la séquence. Capturer l'émission des stimuli pour distinguer un refus réel d'un stimulus non envoyé. Relever les événements et les compteurs ; absence de livraison seule sans preuve du stimulus est inconclusive. |
| Natif optionnel | Seulement si explicitement autorisé, publier un VLAN natif signé appartenant à la liste et recommencer les échanges des deux VLAN. | Non taggé uniquement pour le VLAN natif prévu, tag 802.1Q et VID corrects pour l'autre ; isolation toujours active. |
| Taille | Envoyer des trames complètes jusqu'aux limites convenues, dont 1 514 octets access et 1 518 octets taggés trunk, hors FCS si le point de capture l'exclut ; relever aussi longueurs capturée et sur fil. | Livraisons et tags observés au récepteur et sur le fil. Une capture tronquée, un tag retiré par la carte ou une indication d'offload inexpliquée rend la cellule non concluante. Ne pas fabriquer ni modifier les paquets capturés pour la faire passer. |

Répéter les contrôles avec ACL retirée, compte non admis ou révoqué et session fermée, dans la limite de la fenêtre autorisée. Un refus par ACL, VLAN ou admission doit être distingué d'une panne de chemin par un témoin positif avant/après. La preuve du trunk exige une observation physique valide ; un `bridge_open`, un statut `Connected`, un ping ou un pcap au TAP ne suffisent pas.

## Quotas signés et compteurs

Mesurer séparément chaque sens et ne varier qu'un seul quota à la fois, à charge, MTU, source, route, offloads et versions constants. Après chaque publication, contrôler signature, révision **chargée** et valeur effective ; archiver avant/après pour cette même révision. Les révisions ou redémarrages changent le périmètre de comptage : ne pas soustraire leurs cumuls.

| Sens de la charge utile | Paramètre signé à varier A1 → B → A2 | Limite de l'opt-in |
| --- | --- | --- |
| LAN → client | `ethernet_segments[].bridge.max_unicast_frames_per_second` ; A1 et A2 sans opt-in, B avec valeur autorisée. | Unicast connu vers une destination réservée et session L2 admise, VLAN et ACL permis. Diffusion, multicast, destination inconnue ou simplement apprise et session non admise restent au budget ordinaire. |
| Client → LAN | `subject_bindings[].max_unicast_frames_per_second` du sujet L2 choisi ; A1 et A2 sans opt-in, B avec valeur autorisée. | Unicast connu et autorisé vers le port pont. Autres clients, inconnus, diffusion et multicast conservent le budget ordinaire. |

Le budget ordinaire est de 1 000 trames par fenêtre d'une seconde dans le code examiné. Une valeur opt-in signée doit être comprise entre 1 et 65 536 ; l'interface utilise `0` pour revenir au réglage ordinaire, alors que `0` dans la propriété signée est invalide. Les deux sens ont des budgets distincts. Les mesures de Robert ne vérifient pas leur effet sur un trajet physique.

Sur `GET /api/v1/administration/ports`, relever `data.bridges[].counters` sur le pont identifié : `policyRevision`, `capturedFrames` (trames acceptées en capture, avant dispatch, pas livraisons), `injectedFrames` (envois Npcap réussis, pas réception au pair), `oversizedCaptureRejections`, `ingressRateLimitRejections` (refus du quota à l'entrée **physique**, LAN → client) et `deliveryQueue.full/closed` (file vers LAN). Relever aussi `data.hubs[].ports[].deliveryQueue.full/closed` sur le port session et les compteurs globaux du hub, dont `rateLimited`. Les chaînes décimales doivent rester exactes. Le compteur du pont ne mesure pas directement les refus du quota sujet client → LAN ; le compteur de hub est agrégé, donc corréler fenêtres, événements et témoins et ne pas lui attribuer seul une origine. Les événements peuvent être échantillonnés ou bornés : utiliser les deltas de compteurs et les réceptions, pas le nombre de lignes seul. Des champs absents sont inconnus, pas zéro.

## Mesures avec les outils de Robert

Suivre [lab/protocol-performance/README.md](../../../../lab/protocol-performance/README.md) et sa validation des empreintes iperf et dépendances, du port TCP/UDP autorisé, de la source, du GUID/index et de la route. Le pair lance une seule instance iperf attribuée ; le lanceur `lab/protocol-performance/Invoke-VpnPerformance.ps1` utilise `SourceAddress`, `PeerAddress`, `InterfaceIndex`, `Port`, `IperfPath`, `IperfSha256`, `Stage`, `Scenario`, `Engine`, `Receipt` et un `OutputDirectory` neuf. Pour chaque cellule comparable : au moins 60 s mesurées, échauffement identique, `TcpStreams @(1)`, charges UDP identiques fixées progressivement et `UdpPayloadBytes` constant ; `Passes` identique. Distinguer UDP **intérieur** du tunnel TLS/TCP de son transport extérieur.

Exécuter séparément `Directions @('forward')` depuis le client puis, si nécessaire, inverser physiquement émetteur et récepteur pour le retour avec des routes/source attestées et une identité de scénario par orientation. L'ancien retour iperf a parfois échoué à l'échange JSON ; cette reprise est documentée par [Maxwell](../maxwell/reprise/RECETTE.md), sans conclure que la cause est résolue. Associer `Measure-VpnPerformanceResources.ps1` par rôle/PID/index, les sorties brutes et éventuellement `queues.json` avant/après et les événements bornés décrits dans le README. `compare_vpn_performance.py` accepte des étapes absentes, signalées dans `missingStages` : ne comparer que des trajets et charges attestés comme équivalents. Débit reçu, octets, pertes/gigue UDP, retransmissions disponibles, RTT, ressources, deltas des files, quota et taille constituent des observations distinctes ; vérifier la durée et les résultats complets. Une mesure de performance ne prouve pas l'isolement ni le trunk physique.

## Arrêt, restitution et preuve

À toute divergence de cible, de confiance, de route, de VLAN, de capture ou de politique, arrêter la cellule et conserver le refus exact. Terminer chaque charge, arrêter les seules instances de mesure et captures de cette recette, fermer les sessions de fixture, désactiver le pont de fixture par le parcours prévu et vérifier zéro session et état du pont. Restaurer les seules configurations autorisées selon l'inventaire initial ; vérifier routes, VLAN, offloads, services et état des machines contre cet inventaire. Ne pas remettre en service un tiers ni supprimer une ressource hors périmètre. Une ancienne version qui ne reconnaît pas le quota signé exige d'abord une nouvelle révision de politique compatible publiée par le parcours habilité.

Produire un reçu expurgé indiquant date, versions/hashes, topologie attestée sans secrets, paramètres et révisions, commandes et sens, témoins positifs et négatifs, captures physiques et leurs pertes, résultats récepteurs, deltas et limites, puis état final comparé à l'état initial. Garder les traces brutes privées ; ne pas publier de secrets ou d'identifiants d'infrastructure. Toute cellule non observée est `NOT RUN`, non `PASS`.

## Vérification locale du présent lot

Le 12 décembre 2026, Rust/Cargo 1.99.1 Windows GNU, base `65610a53`, compilation locale verrouillée et hors ligne dans un répertoire temporaire propre du worktree : `cargo +stable-x86_64-pc-windows-gnu test --locked --offline -p kvp-server --lib ethernet_bridge::capture_tests -- --nocapture` : **2 PASS**. Ces tests exercent les limites access/trunk, longueurs incohérentes et tags synthétiques, sans ouvrir Npcap.

Le même exécutable de tests, appelé séparément avec `--test-threads=1` et les filtres ci-dessous, donne **1 PASS par filtre**, sans ouverture d'interface physique :

- `p1_signed_client_unicast_quota_does_not_change_physical_bridge_ingress_quota` ;
- `bridge_quota_signed_opt_in_boosts_only_admitted_l2_unicast` ;
- `signed_ip_acl_filters_both_bridge_directions` ;
- `signed_ethernet_segment_forwards_to_bridge_and_only_admitted_l2_peers` ;
- `signed_physical_trunk_carries_only_its_vlans_and_preserves_access_ports` ;
- `ipv6_p4_signed_bridge_and_opt_in_guards`.

Ces huit tests sont des fixtures en mémoire couvrant capture, politique, dispatch, files et refus associés. Ils ne constituent ni une mesure de débit, ni une capture Npcap réelle, ni une validation physique de l'isolement ou du 802.1Q. Les essais subject Password/AD sur TLS mentionnés dans les preuves antérieures ne sont pas rejoués dans ce lot.
