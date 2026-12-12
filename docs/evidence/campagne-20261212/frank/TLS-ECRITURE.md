# 12 décembre 2026 · Écriture TLS vectorisée

Poste partagé RDC-07, Windows GNU, rustc 1.99.1, Release, deux clients et un serveur TLS 1.3 avec mTLS sur boucle locale. Politique signée et certificats de fixture. Base Rust à c26f64a2 incluant les deux correctifs de quota. L’ancienne expérience d89ac16f du 4 décembre copiait chaque trame dans un tampon et avait échoué au critère de gain sur le banc. Ce lot utilise deux tranches avec write_vectored pour remettre la longueur et le contenu au même appel sur un flux acceptant les vecteurs. Les écritures partielles avancent du nombre d’octets accepté, avec le même délai total, la même fermeture, un seul flush et la barrière de révocation existante à chaque poll.

La sonde avant correctif compte deux opérations pour un flux acceptant l’ensemble de la trame. Après correctif elle en compte une. Les limites de 1, 2 et 137 octets par écriture restituent exactement la trame et son préfixe. Un retour nul ferme le transport sans enregistrer la trame comme envoyée.

## Mesures

La suite `cargo +stable-x86_64-pc-windows-gnu test --locked --offline --release -p kvp-server --test ssl_tls_fabric p1_tls_fabric_preserves_bidirectional_mib_payloads_at_queue_boundary -- --exact --nocapture` fournit le cas mesuré. Les deux exécutables sont construits avant les mesures. Leurs SHA-256 sont `00A2DD3B82D0F2EF769CD7D261D5F752A66132449555A1B9F9FBBA27A32AE5FD` puis `7F34BF76014B67DB55254892738C0ADD2DE72B0D8E9FB6DD255147098FA70A87`. Douze exécutions en ordre alterné, six par version. Les deux récepteurs vérifient la séquence, la longueur, les octets et le SHA-256 du flux. [Mesures des 72 cellules](tls-local.csv)

| Charge par sens | Avant A→B / B→A, Mbit/s médians | Après A→B / B→A, Mbit/s médians |
| --- | ---: | ---: |
| 1 Mio, lot de 1 | 119,11 / 119,11 | 172,82 / 172,82 |
| 1 Mio, lot de 4 | 143,07 / 143,04 | 234,98 / 234,93 |
| 4 Mio, lot de 4 toutes les 5 ms | 9,60 / 9,60 | 9,60 / 9,60 |

Ces volumes courts incluent les synchronisations de la fixture. La dernière cellule mesure une charge cadencée sous quota. Les processus partagent la machine avec les autres travaux de la campagne. Cette comparaison locale motive un essai du candidat sur le trajet physique de référence, avec les mêmes quotas signés et paramètres, pour juger de la valeur sur installation.

## Non-régression

- `cargo test --locked --offline -p kvp-transport-quic --test ethernet_frame_bounds --test g6_bounded_backpressure --test tls_tcp --test wss_data` passe 25 tests sur la branche TLS du composant partagé et sur WSS. Contrôles de tailles, contre-pression et révocation, refus TLS et mTLS, annulation et trames WSS.
- `cargo test --locked --offline -p kvp-server --test ssl_tls_fabric` passe 11 tests, dont retrait de politique, ACL, expiration, isolation et IPv4. L’endurance opt-in est ignorée dans ce rejeu.
- `cargo test --locked --offline -p kvp-server --lib generation_tests` passe 11 tests, dont le refus de génération périmée, les quotas signés, le trunk et les ACL du pont.
