# Campagne de performance VPN sur Windows

Le lanceur reprend la méthode iperf3 de Speed8. Il utilise un transport VPN déjà admis, une source IPv4 et un index d’interface explicites. Le même lanceur sert au natif, à SoftEther et aux versions Kermaria avant/après. Le coordinateur détient la configuration et le cycle ON/OFF du produit.

## Prévol et mesure

1. Préparer un dossier d’exploitation privé et un reçu identifiant les deux machines, les versions Windows, le trajet, le mode de sécurité, le débit du lien, MTU, offloads et coactivité. Relever les binaires effectivement utilisés, leur origine de fabrication, les quotas signés et effectifs, et les interfaces par GUID. Conserver la version et les empreintes des outils sur les deux extrémités. Les champs `Scenario`, `Engine` et `Receipt` n’acceptent que des identifiants courts. Donner le même `Scenario` aux quatre étapes d’un trajet comparable.
2. Vérifier la connexion, la route dans les deux sens et l’index positif donné au lanceur. Tester une première charge courte hors statistique. Réserver le même numéro de port TCP/UDP sur le pair, dans le périmètre de recette. Windows peut réserver certains ports UDP, indépendamment de TCP. Lire `netsh interface ipv4 show excludedportrange protocol=udp` en cas de refus d’ouverture. Garder les exclusions et protections en place.
3. Ouvrir un seul serveur iperf3 sur l’adresse du pair, depuis le canal opérateur. Utiliser uniquement le port et les règles de recette déjà autorisés. Arrêter cette instance à la fin, puis vérifier sa fermeture. Valider préalablement les SHA-256 et la version de son exécutable et de ses dépendances.

```powershell
# Pair. $iperf, $peerIp et $port sont fixés dans le prévol.
& $iperf -s -4 -B $peerIp -p $port -J
```

Sur le client, utiliser Windows PowerShell 5.1 ou PowerShell 7 sur Windows. L’exemple définit une cellule complète par direction pour chaque charge. Prévoir un répertoire de sortie neuf et distinct à chaque étape.

```powershell
$run = @{
    SourceAddress = $clientIp
    PeerAddress = $peerIp
    InterfaceIndex = $clientIndex
    Port = $port
    IperfPath = $iperf
    IperfSha256 = 'BCAFBA4AFF825FA94685B6B3D049F8B1338C69E6DC1D06E6A00AC046191E4999'
    CygwinSha256 = 'D66788FCE4EF1CE787FC1A83F2DD1E063E58BBF0D48AD93164EE195A983C035E'
    Scenario = 'trajet01-tls-l2'
    Stage = 'Before'
    Engine = 'tls-tcp-l2'
    Receipt = 'recu01'
    OutputDirectory = $out
    Passes = 3
    Seconds = 15
    TcpStreams = @(1,4)
    UdpMbps = @(10,50)
    EnduranceSeconds = 180
}
& .\lab\protocol-performance\Invoke-VpnPerformance.ps1 @run
```

Les pins de l’exemple correspondent au [portage Windows 3.22 utilisé par Speed8](https://github.com/ar51an/iperf3-win-builds/releases/tag/3.22). Ils accompagnent le paquet validé pour le banc. Pour un autre paquet approuvé, entrer les pins de ce paquet. Le lanceur vérifie les résultats iperf3 et relit sa route et sa MTU avant et après chaque charge. Une route différente, un tuple différent, une erreur iperf ou un résultat incomplet arrête la série. Garder le dossier échoué pour le diagnostic. Les sorties brutes sont privées et les fichiers `.err` peuvent être vides. Voir aussi la [documentation iperf3](https://software.es.net/iperf/invoking.html).

Rejouer les quatre étapes à niveau de trafic comparable. `Native` utilise le trajet de référence sans VPN et `SoftEther` le trajet de référence VPN. `Before` utilise l’ancienne version Kermaria et `After` le candidat. Répéter pour TLS/TCP L2 et L3, WSS, HTTP CONNECT, OpenVPN, SSTP, WireGuard et chaque mode IPsec/L2TP actif. `-TcpOnly` permet un prévol sans test UDP ou une série où la capacité de transporter UDP est explicitement hors scénario. Les charges UDP sont plafonnées à chaque valeur offerte. Ajuster le plafond et la taille au même niveau sur toutes les étapes d’un scénario. Monter graduellement à partir de la capacité observée, puis rejouer les mêmes valeurs. La fenêtre omise d’une seconde précède la durée mesurée. La charge d’endurance est facultative et s’applique séparément à chaque sens avec le dernier nombre de flux TCP demandé.

Le débit utile vient du récepteur. Les retransmissions viennent du compteur de l’émetteur lorsqu’il est exposé. Les données ICMP donnent min, médiane, p95 par rang supérieur et nombre de réponses. La valeur sous 1 ms est représentée par 0 ms dans le calcul et comptée explicitement. La sonde IPv4 DF cherche le plus grand écho observé sous son plafond. Le résultat est une borne observée, avec des causes d’échec possibles autres que la fragmentation. L’option `-DfCeiling` adapte le plafond au scénario. Employer `-SkipIcmp` uniquement si la mesure n’est pas réalisable et conserver le motif dans le reçu.

Le scénario documente les sessions du moteur réellement observées. Quatre flux iperf d’un poste constituent une seule charge multi-flux et se distinguent d’un essai multi-client. Pour approcher la saturation réelle des files, corréler les compteurs d’admission, de files pleines et de rejets d’offload à la même session et aux fenêtres de charge. Lire les relevés au travers du contrôle autorisé du protocole et vérifier que les identités ou générations de compteurs concordent. Un code de succès du lanceur démontre la mesure. L’autorisation, la révocation, l’isolement, les refus et les conditions de retour du service restent des preuves distinctes.

### Deux initiateurs pour un trajet limité

Si le mode retour iperf échoue pendant l’échange de résultats, lancer la mesure avec -Directions forward, fermer le pair, puis inverser les rôles physiques et recommencer. Attribuer une identité de scénario par orientation. Conserver les mêmes binaires, les ports, la MTU et les charges. Le manifeste enregistre les sens demandés. Un ancien manifeste sans cette propriété attend les deux sens.

Le lanceur demande par défaut le compte rendu du pair avec `--get-server-output`. Pour isoler son effet dans un passage distinct, utiliser `-SkipServerOutput`. Les résultats de contrôle iperf et le résumé du récepteur restent exigés. La matrice ne compare que les résultats du même mode. Une endurance aller dans ce mode perd ses intervalles récepteur embarqués, sauf collecte distincte sur le pair.

La reprise du banc TAP illustre ce parcours et le relevé des refus du quota de trames. [Deux fenêtres indépendantes et mesures UDP](../../docs/evidence/campagne-20261212/maxwell/reprise/RECETTE.md)

Pour attribuer les compteurs à un seul point UDP de la courbe, utiliser `-UdpOnly -Directions forward -Passes 1 -UdpMbps <valeur>` depuis son émetteur. Relever les compteurs immédiatement avant et après cette série et fournir son propre `queues.json`. Le JSON et le CSV incluent la cadence demandée en datagrammes/s, le compte émetteur et l’étendue des séquences du récepteur avec les trous signalés. Le nombre de datagrammes de charge utile comptabilisés est déduit des octets au récepteur à taille fixe lorsque la division est exacte. Le rapport ne déduit pas la livraison en soustrayant les trous de l’étendue des séquences. Dans le JSON du client iperf3 3.22, le pourcentage signalé peut utiliser le dénominateur émetteur. Examiner les comptes, les octets et les durées des deux extrémités avant de conclure à un écart de pertes, en particulier après omission ou fin de fenêtre décalée. [Relecture des bruts 1.0.71](../../docs/evidence/campagne-20261212/robert/IPERF-RETOUR-ET-QUOTA.md) La cadence demandée suppose un datagramme par trame pour le modèle de quota. Contrôler le MTU et les compteurs de trames pour appliquer cette hypothèse au trajet.

## CPU, mémoire et compteurs de transport

Sur chaque poste à observer, lancer en parallèle du test un collecteur local par rôle. Synchroniser les horloges et relever tout décalage. Sélectionner les PID des processus réellement chargés (client, moteur, pair, proxy) et les index de leurs cartes. Utiliser un fichier neuf par rôle, préparé hors du futur dossier de mesure. Le collecteur s’arrête à la durée demandée. Par défaut, 24 charges de 15 secondes avec une seconde écartée, puis deux charges de 180 secondes demandent au moins 746 secondes. Ajouter une marge couvrant les prévols et la fermeture.

```powershell
$sample = @{
    Role = 'Server'
    ProcessId = @($enginePid)
    InterfaceIndex = @($lanIndex, $transportIndex)
    OutputPath = $resourceFile
    SampleGuestCpu = $true
    SampleTcpV4 = $true
    Seconds = 900
    IntervalSeconds = 2
}
& .\lab\protocol-performance\Measure-VpnPerformanceResources.ps1 @sample
```

Placer ensuite les fichiers `resources-Client.jsonl`, `resources-Server.jsonl`, `resources-Peer.jsonl` et éventuellement `resources-Proxy.jsonl` dans le dossier du passage. Les PID sont liés à leur heure de création. Les interfaces sont relues par index et GUID. Utiliser une fenêtre dédiée par série et relancer la collecte après redémarrage du moteur. Le CPU processus est exprimé en pourcentage d’un cœur, avec 100 par cœur pleinement utilisé. Les maxima de mémoire sont des échantillons, en octets. Le compteur `systemTcpV4SegmentsResentDelta` couvre toute la machine pendant la fenêtre observée. La valeur de retransmission du flux iperf reste absente quand le portage ne la fournit pas. Le compteur système peut inclure le transport VPN extérieur ou d’autres échanges.

Pour rattacher les relevés de files et de pont obtenus par les interfaces officielles à une série, fournir facultativement un `queues.json` avec deux objets `before` et `after`. Chacun contient l’instant `utc` ISO 8601 avec décalage, le même identifiant opaque `instance` (processus, démarrage, politique, pont et session stables), et `counters`, dictionnaire de compteurs cumulés entiers. Réserver ces champs aux mesures réellement disponibles. Le pont expose notamment `capturedFrames`, `injectedFrames`, et selon version `oversizedCaptureRejections` et `ingressRateLimitRejections`. Conserver les événements de file séparément des compteurs de quota. L’agrégateur vérifie le périmètre temporel et l’identité de l’instance puis rend `null` pour tout compteur décroissant.

Pour corréler les refus à chaque transfert, exporter en privé un extrait JSONL borné du moteur observé sous le nom `engine-events.jsonl`. Chaque ligne est un événement JSON de `event_record`. Placer à côté un `engine-scope.json` avec `mode`, `organizationId`, `hubId`, `sessionPort` et éventuellement `bridgePort`. Les ports sont les identifiants numériques du fabric. Conserver un seul moteur et une seule génération sur l’ensemble de la fenêtre. La série restitue les nombres d’événements pendant chaque appel iperf, échauffement inclus. Sur la base du 12 décembre, `delivery_queue_full` et `bridge_delivery_queue_full` regroupent les échecs de mise en file, y compris les files fermées. Le signal `bridge_capture_oversized_rejected` est émis à la première occurrence. Le différentiel du compteur du pont fournit le nombre de rejets. L’absence de signal dans un extrait ne démontre ni une livraison ni l’absence de saturation.

## Matrice JSON et CSV

```powershell
python -B .\lab\protocol-performance\compare_vpn_performance.py $native $softEther $before $after --output $json --csv $csv
```

Python 3.11 ou plus récent, bibliothèque standard. Chaque argument positionnel désigne un dossier de série. Les sorties doivent être neuves. Un dossier échoué ou une incohérence avec un résultat brut arrête le calcul. Une étape indisponible peut être omise. Elle figure alors dans `missingStages`. Les charges avec durées, fenêtres omises, nombres de répétitions, outils ou paramètres différents sont séparées. La comparaison Kermaria avant/après exige le même moteur logique, les mêmes adresses, port et MTU. Distinguer les versions dans les reçus. L’identité de scénario certifie que les opérateurs ont vérifié le trajet de référence et les machines, y compris si l’adresse de mesure change pour le natif ou SoftEther.

La cible de débit est la médiane mesurée de SoftEther quand le trajet est comparable. Examiner en plus la dispersion, les pertes et la gigue UDP, les latences, la charge des processus, les retransmissions et les pertes de files. Un ratio de 1 représente la parité de débit. L’outil donne ces indicateurs par cellule. Le verdict global demande les contrôles de session et la validation du trajet. L’endurance utilise les intervalles récepteur d’au moins 0,9 s hors échauffement. Les intervalles en sens aller demandent un pair en mode JSON. Les fenêtres de ressources sont alignées sur les instants UTC du processus iperf, en écartant la durée d’échauffement initiale. Un échantillon ne suffit pas à calculer un delta.

## Vérification locale

Le témoin intégré vérifie les empreintes Speed8, réserve un port compatible TCP et UDP sur la boucle locale, lance le pair et le collecteur, puis vérifie la fermeture de l’écoute. Il couvre un flux TCP et une charge UDP à 10 Mbit/s dans chaque sens. Il produit une série `Loopback`, réservée au contrôle de l’outil.

```powershell
$local = & .\lab\protocol-performance\Test-VpnPerformanceLoopback.ps1 -IperfPath $iperf -OutputDirectory $privateTemp -Passes 3
python -B .\lab\protocol-performance\compare_vpn_performance.py $local --output $localJson --csv $localCsv
python -B -m unittest discover -s lab/protocol-performance -v
```

## Profils de coût dans le code produit

Les deux fixtures locales rejouent les chemins compilés du dépôt courant. Pour le commutateur, choisir un dossier temporaire propre et un terminal avec la chaîne Rust. La première commande construit uniquement la bibliothèque du commutateur. Le compilateur de la fixture réutilise cette bibliothèque.

```powershell
cargo build --offline --locked --release -j 1 -p kvp-switch --lib --target-dir $bench
if ($LASTEXITCODE) { throw 'kvp-switch build failed' }
$switch = Join-Path $bench 'release/libkvp_switch.rlib'
$profile = Join-Path $bench 'profile_switch.exe'
rustc --edition=2021 -D warnings -O --extern "kvp_switch=$switch" lab/protocol-performance/profile_switch.rs -o $profile
if ($LASTEXITCODE) { throw 'Profiler build failed' }
& $profile | Set-Content -LiteralPath (Join-Path $bench 'switch.csv') -Encoding utf8
if ($LASTEXITCODE) { throw 'Switch fixture failed' }
```

Le test vérifie les limites d’admission 1 000 et 1 200, le premier refus et la fenêtre suivante dans les deux sens. La mesure de coût garde un temps logique fixe pour les quotas et utilise un chronomètre indépendant. Les tailles de table et les nombres de ports varient. Chaque mesure vérifie le nombre de livraisons, le port cible et la longueur. La capacité de file du produit reste celle de sa configuration.

La fixture TAP utilise une nouvelle session PowerShell 7.4+ et compile en mémoire le transport de trames .NET réel. Un flux mémoire synchronisé représente la frontière d’E/S. Le profil mesure les allocations du thread actif sur cinq passages après échauffement. Chaque lecture et chaque écriture exige les deux contrôles d’autorisation attendus.

```powershell
# Dans une nouvelle session pwsh
& .\lab\protocol-performance\Measure-TapFrameCost.ps1 | ConvertTo-Json | Set-Content -LiteralPath $tapJson -Encoding utf8
```

Ces profils isolent les coûts de traitement local. La mesure du débit VPN utilise le lanceur et le pair sur le trajet effectivement configuré.

### Coût du fabric TLS et WSS

`Measure-WssFabricCost.ps1` réemploie le serveur et les pairs de la fixture signée de `ssl_tls_fabric`. Il compile une copie privée du test et produit le CSV de 18 fenêtres directionnelles sur la boucle IPv4. La charge garde une seule trame en vol par direction. Le profil WSS avec TCP_NODELAY ne modifie que les sockets clientes de la fixture. [Résultats et commande](../../docs/evidence/campagne-20261212/robert/PERFORMANCE-MULTIPROTOCOLE.md)
