# Performance du 12 décembre 2026 · observations locales

Banc logiciel Windows 10.0.26300, Windows PowerShell 5.1.26100.9818 et PowerShell 7.6.9, .NET 10.0.14, Rust 1.99.1, Python 3.14.7. Base produit `c26f64a2`, incluant `530140f7` et `cbeb8bb1`. Mesures locales dans le worktree Robert, sur poste partagé. Les valeurs de temps peuvent varier avec la charge. [Mode opératoire de la campagne](../../../../lab/protocol-performance/README.md)

## Décision pour le lot de mesure

L’outil est exploitable pour les passages de recette. **La qualification des performances VPN reste ouverte.** Il manque les quatre séries sur trajets comparables, l’identification des programmes installés et des quotas effectifs, et la corrélation des compteurs et des sessions. Les valeurs de boucle locale et les coûts ci-dessous sont exclus de la comparaison avec SoftEther.

| Cas local | Observation | Portée |
| --- | --- | --- |
| TCP et UDP, un flux, 3 s après 1 s omise | 3 passages et 2 sens, 12 transferts. Les 12 fenêtres contiennent chacune 3 ou 4 échantillons de ressources après exclusion de l’échauffement initial. | Pair iperf3 3.22 sur la boucle IPv4, collecteur du processus pair et compteurs machine. |
| TCP à 1 et 4 flux, UDP à 10 et 50 Mbit/s | 8 transferts courts reçus. Deux cellules TCP distinctes de 30 s à 4 flux ont aussi abouti pendant la mise au point. | Relecture des sorties brutes iperf3 de ces deux cellules d’endurance. |
| ICMP et DF | 5 réponses sur 5 sous la résolution de 1 ms. Écho IPv4 DF de 1 500 octets au plafond testé. | Les zéros de latence agrégés signifient ici moins de 1 ms. |
| Refus | Empreinte de l’exécutable et index de source erronés refusés avant le démarrage de la série. Un refus initial de liaison UDP a arrêté et marqué le passage en échec. Cause exacte de ce refus indéterminée. | Le témoin intégré vérifie désormais la disponibilité TCP et UDP sur le même port de boucle locale. |
| Tests de la matrice | 12 tests Python réussis, avec quatre références synthétiques, reprise de compteurs, instants, sens, doublons, portée des événements et non-comparabilité. | Validation des calculs et des refus. |

Les empreintes des outils et les mesures agrégées figurent dans [loopback.json](loopback.json). Le portage Speed8 ne renseigne pas les retransmissions du socket TCP dans ces relevés. Le compteur Windows `SegmentsResent` couvre tous les flux IPv4 et reste distinct. La matrice prend les octets et la durée de `end.sum_received`. Dans le format TCP rencontré, le booléen `sender` peut être vrai dans les deux sommes côté client.

## Fabric TLS/TCP Rust

Les trois exécutions optimisées emploient le serveur et deux pairs de la fixture signée existante. Les trames et leurs charges utiles sont comparées à réception. Le SHA-256 est vérifié dans les deux sens. La capacité de file est constante. Les lots changent la fréquence de synchronisation des pairs dans le test. [Reçus de la fixture et des quatre tests serveur de quotas](tls.json)

| Charge par sens | Lot | Espacement | Médiane A vers B | Médiane B vers A |
| --- | ---: | ---: | ---: | ---: |
| 1 Mio | 1 | aucun | 100,62 Mbit/s | 100,61 Mbit/s |
| 1 Mio | 4 | aucun | 142,03 Mbit/s | 142,01 Mbit/s |
| 4 Mio | 4 | 5 ms | 9,60 Mbit/s | 9,60 Mbit/s |

La dernière ligne est limitée par la cadence de la fixture. La charge mixte de 30 secondes a livré 6 001 trames et 4 172 060 octets vérifiés par sens. Les échantillons du processus couvrent serveur, pairs et harnais dans le même exécutable. Les quatre tests de quotas ont réussi sur les chemins des politiques signées. La sortie de la suite TLS générale lancée avant interruption n’a pas été récupérée et est exclue du bilan.

## Coûts du commutateur et du client

Pour 1 514 octets, cinq passages de 10 000 trames par case donnent les médianes suivantes. Les deux tailles testées totalisent 1 200 000 livraisons vérifiées. Le temps logique de quota est fixé à l’intérieur d’une fenêtre pour isoler le coût du commutateur. [120 échantillons de commutation en mémoire](switch.csv)

| Ports | Adresses apprises | Client vers pont | Pont vers client |
| ---: | ---: | ---: | ---: |
| 2 | 2 | 168 ns | 157 ns |
| 128 | 2 | 797 ns | 960 ns |
| 2 | 1 024 | 1 532 ns | 1 541 ns |
| 2 | 4 096 | 6 727 ns | 7 421 ns |

Le chemin `Hub::forward_inner` parcourt la table des MAC à chaque trame acceptée pour en retirer les entrées expirées. Le parcours des ports est également complet pour une destination connue. Les expériences proposées pour les grands hubs sont de différer le balayage jusqu’à la prochaine échéance possible et d’évaluer la résolution directe d’un port connu, en conservant les ACL, l’âge exact, les réservations, les gardes MAC et les refus sur table pleine.

Dans la fixture .NET utilisant un flux mémoire synchrone, la réception du transport TAP alloue en médiane 1 632 octets pour une trame de 60 octets et 3 088 octets pour une trame de 1 514 octets. L’émission mesure zéro octet alloué sur le thread testé. Les 200 000 opérations contrôlent chacune la présence de deux vérifications d’autorisation. Le tampon temporaire de lecture est une piste de réutilisation sous le sémaphore existant, avec propriété indépendante des données rendues. Le pilote et le pont physique nécessitent leurs propres mesures. [20 échantillons TAP .NET](tap.csv)

## Commandes de vérification

Utiliser la procédure du lanceur pour le témoin PowerShell, le collecteur, les deux profils et le calcul JSON/CSV. Pour le serveur, les commandes équivalentes ci-dessous supposent un dossier cible privé et le cache Cargo déjà approvisionné.

```powershell
$env:CARGO_TARGET_DIR = $privateBuild
$env:CARGO_PROFILE_RELEASE_DEBUG = '1'
$env:CARGO_INCREMENTAL = '0'
cargo test --locked --offline --release -j 2 -p kvp-server --test ssl_tls_fabric --no-run
$test = (Get-ChildItem (Join-Path $privateBuild 'release/deps') -Filter 'ssl_tls_fabric-*.exe').FullName
1..3 | ForEach-Object {
    & $test p1_tls_fabric_preserves_bidirectional_mib_payloads_at_queue_boundary --exact --nocapture
    if ($LASTEXITCODE) { throw 'TLS fabric test failed' }
}
$env:KVP_TLS_SOAK_SECONDS = '30'
& $test tls_fabric_keeps_bidirectional_sessions_during_sustained_traffic --exact --ignored --nocapture
cargo test --locked --offline --release -j 1 -p kvp-server --lib quota -- --test-threads=1
python -B -m unittest discover -s lab/protocol-performance -v
```
