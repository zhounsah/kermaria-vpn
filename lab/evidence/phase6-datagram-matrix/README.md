# Matrice comparative séquentielle — LAB_ONLY

Deux VM Alpine QEMU, captures TAP de contrôle, banc point à point mTLS hors serveur. Profils dans l’ordre affiché, une session par mode, MTU et état PMTU hérités entre profils : le dernier profil Streams laisse 1280 lors de la connexion DATAGRAM. Les résultats ne sont pas indépendants et le succès ne réfute pas la panne ciblée 1500→1280. Une seule série, netem non apparié, captures bornées à 500 trames, binaires debug. Les unités TAP peuvent être agrégées par offload ; aucune taille de paquet sur le fil ne peut être déduite des captures seules. Les 20 RTT portent sur réponses reçues, centiles p95/p99 peu représentatifs. UDP reçu compte des datagrammes non uniques. CPU correspond à une moyenne par processus sur le profil ; RSS en Kio. Débit TCP actif calculé sur la durée de réception, pas une capacité de lien.

| Mode | Profil | ICMP | RTT p50/p95/p99 ms | TCP octets | TCP actif Mbit/s | UDP reçus/500 | CPU A/B % | RSS A/B Kio |
|---|---|---:|---|---:|---:|---:|---|---|
| stream | normal | 20/20 | 1.751 / 3.159 / 3.159 | 2097152 | 32.6091 | 500 | 8.29 / 8.7 | 7512 / 7700 |
| stream | loss1 | 20/20 | 4.82 / 36.853 / 36.853 | 2097152 | 26.3194 | 500 | 3.49 / 3.57 | 7556 / 7708 |
| stream | loss5 | 20/20 | 7.781 / 21.327 / 21.327 | 2097152 | 27.0382 | 500 | 10.49 / 11.21 | 7560 / 7716 |
| stream | mtu1280 | 20/20 | 3.765 / 6.053 / 6.053 | 2097152 | 23.2154 | 500 | 8.65 / 8.94 | 7612 / 7796 |
| stream | mtu1280-loss1 | 20/20 | 3.176 / 34.645 / 34.645 | 2097152 | 32.5075 | 500 | 3.38 / 3.47 | 7612 / 7816 |
| stream | mtu1280-loss5 | 20/20 | 3.675 / 35.754 / 35.754 | 2097152 | 26.5859 | 500 | 10.67 / 11.31 | 7612 / 7816 |
| datagram | normal | 20/20 | 1.698 / 2.816 / 2.816 | 2097152 | 25.6817 | 500 | 10.09 / 9.03 | 7636 / 9616 |
| datagram | loss1 | 20/20 | 1.656 / 3.045 / 3.045 | 2097152 | 19.6003 | 493 | 11.33 / 10.07 | 7640 / 9644 |
| datagram | loss5 | 20/20 | 1.683 / 2.576 / 2.576 | 2097152 | 5.9144 | 483 | 10.58 / 9.74 | 7644 / 9668 |
| datagram | mtu1280 | 20/20 | 1.713 / 2.302 / 2.302 | 2097152 | 23.7225 | 500 | 10.57 / 9.96 | 7644 / 9712 |
| datagram | mtu1280-loss1 | 20/20 | 1.681 / 2.553 / 2.553 | 2097152 | 22.7141 | 493 | 9.81 / 9.0 | 7644 / 9712 |
| datagram | mtu1280-loss5 | 20/20 | 1.618 / 2.651 / 2.651 | 2097152 | 8.2711 | 487 | 13.03 / 12.33 | 7708 / 9712 |

Données brutes, `summary-analyzed.json`, `pcap-analysis.json` et sorties de charge incluses. `cleanup.txt` confirme namespace absent et VM arrêtées. Le binaire a été compilé à partir de l’instrumentation avant retouche purement textuelle des commentaires et formatage ; les empreintes complètes des sources ne sont pas archivées pour ce passage. Les clés éphémères sont absentes.

Reproduction : commandes phase 5 avec `KVP_BENCH_CAPTURE=1` et les six profils par défaut du script archivé `harness-measured.py` ; le SHA de ce script dépend des fins de ligne CRLF originales du poste. Aucun choix de mode n’est déduit de cette série.
