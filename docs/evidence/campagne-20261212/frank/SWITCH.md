# 12 décembre 2026 · Commutation Ethernet locale

Sur la référence Rust de 42b86852, la commutation balayait la table MAC à chaque trame acceptée puis tous les ports pour une destination connue. Le moteur conserve désormais une borne inférieure de l’horodatage de la plus ancienne entrée. Il recalcule cette borne au balayage, dès que l’âge maximal peut être atteint. Le rafraîchissement et la suppression d’une entrée peuvent avancer un balayage, jamais le retarder. Pour les destinations connues, le moteur interroge le port exact, puis applique la même décision de sortie, les ACL et le VLAN. Les trames de diffusion et les adresses inconnues parcourent les ports.

## Mesures

RDC-07, rustc 1.99.1 GNU, `cargo build --offline --locked --release -p kvp-switch`. La sonde de Robert au commit 3aaf9a3d, `lab/protocol-performance/profile_switch.rs`, est compilée avec `rustc --edition=2021 -O` et la bibliothèque de chaque version. Cinq passages de 10 000 trames par case avec vérification de la destination et des compteurs. [240 mesures](switch-local.csv)

| Ports et MAC apprises | Client vers pont avant → après | Pont vers client avant → après |
| --- | ---: | ---: |
| 2 ports, 2 MAC | 145,11 → 124,86 ns | 137,73 → 124,34 ns |
| 2 ports, 4 096 MAC | 5 451,87 → 134,08 ns | 5 423,88 → 125,32 ns |
| 128 ports, 2 MAC | 676,77 → 136,56 ns | 755,35 → 128,86 ns |

Médianes par trame unicast de 1 514 octets en mémoire, horloge du quota figée par la sonde. Ces mesures décrivent le coût local des décisions de commutation. Elles excluent capture physique, tunnel, pilotes et pression des files.

## Vérification

Les 24 tests de `cargo test --locked --offline -p kvp-switch --lib --test fabric_isolation --test hub_integration --test l2_qualification_fdb` passent. Le nouveau témoin fixe la sortie sur une destination connue avant et à sa limite d’âge après rafraîchissement et retrait d’ACL. Il exerce aussi la table pleine et la frontière supérieure de l’horloge. Une comparaison ponctuelle hors dépôt a vérifié 192 000 séquences élémentaires identiques entre les deux bibliothèques. Elle compare livraison ou erreur, table MAC, compteurs et état du port à chaque opération. Elle couvre six valeurs d’âge, quatre capacités et deux durées de garde.

La suite intégrée serveur avec écriture vectorisée et ce changement donne 85 tests de bibliothèque réussis et 11 tests de fabric TLS réussis, avec l’endurance opt-in exécutée séparément.
