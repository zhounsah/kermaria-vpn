# Copies et réinjection L3 — 12 décembre 2026

## Résultat

Sur la base `48e3ec2079accf0c4780caf01de882d4344a5eef`, les deux clones complets de `RouterInterface` à l'entrée et à la sortie du routeur sont remplacés par des emprunts. Le voisinage, les validations et la propriété de l'origine de chaque paquet restent inchangés. Les copies IPv4 et Ethernet restent présentes ; leur suppression demanderait de modifier le contrat ou la représentation du paquet, sans justification suffisante ici.

Dans la fixture en mémoire, la médiane des dix médianes de sept séries passe de **868,8 à 664,7 ns/trame** pour `RouterEngine::process_with_origin` avec voisin connu, soit **−23,5 %** dans ces conditions. Le dispatch complet avec deux passages du fabric et file drainée passe de **2 579,1 à 2 636,8 ns/trame** : sa variabilité ne permet pas de revendiquer un gain global. Ce ne sont ni des débits réseau ni une recette native.

## Protocole

Windows local, Rust GNU `rustc 1.99.1 (58cf8f9c3 2026-10-13)`, profil Cargo `release` avec `CARGO_PROFILE_RELEASE_DEBUG=1`, un thread de test. Le test ignoré `router::tests::measure_l3_copy_and_reinjection` utilise la fixture `sample` existante, une politique commercialement vérifiée et des sessions simulées par certificat. Il n'ouvre ni socket ni périphérique. Chaque série comprend 10 000 trames Ethernet de 1 242 octets : IPv4 de 1 228 octets, dont 1 208 octets de corps synthétique, dimensionné comme un en-tête UDP et 1 200 octets de charge. Le corps est synthétique et l'en-tête UDP n'est pas validé ; seul le trajet IPv4/Ethernet est exercé.

L'échange ARP sollicité et sa première livraison sont vérifiés avant le chronométrage. Le cache déjà appris est rafraîchi dans la préparation des séries ; ARP n'est pas dans les temps mesurés. L'horloge logique du dispatch avance d'une milliseconde par trame : les quotas ordinaires restent actifs et ne sont pas dépassés. La file de sortie est drainée et vérifiée à chaque trame, sans saturation. Le temps de dispatch comprend la copie de la trame d'entrée, les deux passages du fabric, les admissions, l'origine et la file. Le temps routeur comprend la validation IPv4, le voisinage, l'encapsulation et la gestion des événements. Les étapes isolées ne sont pas additives.

Le témoin A garde les clones ; B utilise les emprunts. Les exécutables ont été conservés dans le seul cache Cargo autorisé, SHA-256 respectifs `94760f2f13aaa665697aeac1e2038a4fb5847d8fc1416da5cfb67f91308c6b9c` et `676c660e6098c58476b2d014508e6afefd086196057c30e2a3bc41d28cd189d2`. Après compilation, seul un commentaire du test a été précisé, sans changement du code exécuté. L'ordre est ABBA répété cinq fois ; chaque nombre ci-dessous est la médiane de sept séries, en ns/trame :

| Paire chronologique | Routeur A | Routeur B | Dispatch A | Dispatch B |
| ---: | ---: | ---: | ---: | ---: |
| 1 | 799,5 | 561,7 | 2 334,5 | 2 239,4 |
| 2 | 1 017,6 | 598,3 | 2 868,2 | 2 465,9 |
| 3 | 901,9 | 661,5 | 2 702,5 | 2 606,0 |
| 4 | 822,1 | 667,8 | 2 401,7 | 2 667,6 |
| 5 | 805,1 | 711,3 | 2 233,7 | 2 697,3 |
| 6 | 928,4 | 779,2 | 2 840,9 | 3 018,6 |
| 7 | 824,8 | 651,6 | 2 455,6 | 2 589,9 |
| 8 | 835,7 | 618,5 | 2 426,5 | 2 387,5 |
| 9 | 1 017,4 | 945,3 | 3 054,6 | 3 486,9 |
| 10 | 1 053,8 | 853,0 | 3 097,0 | 3 303,8 |

Le premier témoin indépendant mesurait 251,8 ns pour les deux clones, 46,1 ns pour la copie IPv4 et 57,5 ns pour `ethernet_frame`. Dans les dix passages alternés, les médianes de ces trois étapes témoins pour A valent respectivement 227,3, 45,5 et 53,9 ns ; elles incluent allocation et libération. Une seule interface par hub et un voisin par interface sont présents. Les bornes observées et l'absence de mesure du client Password dans le profil interdisent d'extrapoler ce pourcentage à d'autres politiques ou au trafic natif.

## Vérification ciblée

Le cache utilisé est `C:\Users\zhounsah\.codex\worktrees\vpn1212-robert\kermaria-vpn\.tmp\robert-1212-reprise\cargo`. Le workdir est `C:\Users\zhounsah\.codex\worktrees\vpn1212-robert-l3-copies\kermaria-vpn`. Avec Cargo dans le PATH et `CARGO_INCREMENTAL=0` :

```powershell
cargo test --locked --offline --release -j 1 -p kvp-server --lib --target-dir C:\Users\zhounsah\.codex\worktrees\vpn1212-robert\kermaria-vpn\.tmp\robert-1212-reprise\cargo router::tests::measure_l3_copy_and_reinjection -- --exact --ignored --nocapture --test-threads=1
cargo test --locked --offline --release -j 1 -p kvp-router --test routing --target-dir C:\Users\zhounsah\.codex\worktrees\vpn1212-robert\kermaria-vpn\.tmp\robert-1212-reprise\cargo -- --test-threads=1
```

Le second ordre a réussi **7/7** contrôles : routes et ACL dans les deux sens, organisation/hub, checksum, TTL, fragmentation et MTU. Dans l'exécutable serveur candidat, les huit filtres exacts suivants ont chacun réussi, un par invocation avec `--exact --test-threads=1` :

```text
router::tests::arp_requires_solicitation_identity_and_valid_pending_time
router::tests::pending_arp_preserves_each_packet_origin
router::tests::l3_pending_packet_is_not_delivered_after_source_session_revoked
router::tests::live_l3_packet_crosses_router_and_queued_origin_is_rechecked
router::tests::truncated_icmp_must_not_generate_router_error
router::tests::acl_source_and_icmp_errors_fail_closed
router::tests::signed_password_network_limits_both_directions
password_network_transition_tests::routed_udp_hits_client_then_router_budgets_independently_of_l2_peer_quota
```

Ces contrôles exercent le voisin sollicité, l’origine distincte des paquets en attente, le retrait puis remplacement d’une génération, le droit réseau Password et les refus des quotas ordinaires. Aucun banc n’a été sollicité pendant ces mesures.

Lors de l’intégration, Robert a contrôlé l’égalité du code de production de `router.rs` avec le candidat mesuré. Le binaire candidat `676c660e6098c58476b2d014508e6afefd086196057c30e2a3bc41d28cd189d2` a également passé les deux contrôles ci-dessous. Le premier exerce la publication et le retrait des budgets opt-in avec continuité du TAP. Le second exerce le grant et le transit KVP4 sur TLS en boucle locale. Ces deux relectures ont réutilisé l’exécutable déjà compilé.

```text
password_network_transition_tests::signed_routed_budget_delivers_offered_udp_preserving_control_and_l2_on_publication
password_network_transition_tests::tls::signed_kvp4_session_routes_ipv4_in_both_directions_on_tls_loopback
```
