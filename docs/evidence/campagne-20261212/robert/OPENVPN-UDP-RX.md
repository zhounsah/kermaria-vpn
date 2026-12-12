# OpenVPN · file de réception UDP et retransmissions TCP

Le retour OpenVPN Rust à quatre flux de Guilhem a mesuré 4 441 retransmissions en 3 s. Les données de cette fenêtre indiquent le débit et les retransmissions de l’émetteur TCP. La nouvelle mesure reprend OpenVPN Community 2.7.0 et exactement le même binaire Linux iperf3 3.20. Elle ajoute les compteurs IPv4 par namespace et ceux de la socket UDP OpenVPN. [Mesure initiale](../guilhem/mesures.json) · [48 nouvelles fenêtres expurgées](openvpn-linux.csv)

Les **4 441 retransmissions** constituent le total côté émetteur pour les **quatre flux TCP** du retour `-R` OpenVPN Community sous contrôle Rust signé. Le récepteur a livré **310 509 568 octets en 3,0011 s** pour une durée nominale de 3 s, à **827,729 Mbit/s** dans le relevé. Les 836 retransmissions du retour P1 viennent d’une autre fenêtre. Le détail par flux, la durée de l’émetteur et la valeur d’omission de la passe P4 initiale manquent. La preuve minimale pour ces trois données est le JSON iperf de cette même passe, relié au reçu, avec `start.test_start`, `end.sum_sent`, `end.sum_received` et les quatre entrées de `end.streams`. L’attribution des pertes demande aussi les compteurs UDP de cette fenêtre. [Mesure initiale](../guilhem/mesures.json)

Le [harnais local](../../../../lab/protocol-performance/measure_openvpn_linux.py) contrôle désormais la concordance des octets et des retransmissions entre l’agrégat et les flux des prochaines fenêtres. Le reçu de recette distingue durée émetteur, durée récepteur, omission configurée et débit en Mbit/s. La logique a été vérifiée hors ligne, avec des JSON existants et des cas de validation du parseur. La mesure historique conserve ses seuls champs observés.

## Localisation sur le contrôle Rust signé

WSL2 Linux 6.18.33.2 en namespaces anonymes privés. Les trois tours réutilisent le contrôleur Rust LAB_ONLY compilé sur `65610a53`, les baux signés inchangés, deux TUN privés, TLS 1.3, contrôle du certificat pair et deux réponses ICMP dans chaque sens avant trafic. Les tours changent l’ordre des charges et restaurent les namespaces et le matériel. L’émetteur et le récepteur sont sur le même noyau. Aucun protocole Windows installé n’est couvert par ces mesures.

| Charge en 3 s, trois tours | Débit utile min–max (Mbit/s) | Retransmissions par tour | Rejets de la socket UDP réceptrice par tour |
| --- | ---: | --- | --- |
| TUN retour via `-R`, TCP P4 | 364,77–942,14 | 5 270 / 3 168 / 2 303 | 5 270 / 3 168 / 2 303 |
| TUN même sens physique, émetteur qui initie, TCP P4 | 547,28–851,77 | 5 156 / 3 184 / 4 836 | 5 165 / 3 184 / 4 842 |
| TUN sens opposé, TCP P4 | 207,92–900,46 | 4 830 / 5 250 / 943 | 4 830 / 5 273 / 976 |
| TUN retour P4, MSS demandé de 1 300 octets | 344,51–829,17 | 5 453 / 1 777 / 2 665 | 5 458 / 1 777 / 2 665 |
| TUN retour P4, offre de 50 Mbit/s par flux | 199,86–199,87 | 1 012 / 906 / 934 | 1 012 / 941 / 958 |
| TUN retour P4, offre de 150 Mbit/s par flux | 228,53–599,57 | 2 732 / 3 121 / 1 252 | 2 732 / 3 143 / 1 253 |

La file UDP réceptrice avait un plafond effectif de 212 992 octets. Sur chaque fenêtre TUN, le delta des rejets de la socket correspond exactement à `UdpRcvbufErrors` du namespace du récepteur. Sur le premier retour P4, le veth reçoit 260 333 paquets, la socket en rejette 5 270, puis 255 063 passent au TUN. Le compte TCP de 5 270 contient 5 243 retransmissions rapides relevées au noyau. Les décomptes de fragmentation/réassemblage IPv4 et de rejet RX veth/TUN sont à zéro pour ces fenêtres. Le témoin veth peut retransmettre en charge extrême à plus de 68 Gbit/s de débit utile. Il ne présente aucun rejet de socket UDP ici. La signature de pertes de file du TUN apparaît dans les deux sens et avec un initiateur physique inversé. La réduction du MSS et l’offre cadencée à 200 Mbit/s agrégés ne l’éliminent pas.

Le protocole de Guilhem utilise aussi le TUN OpenVPN et les mêmes binaires externes. Le mécanisme est reproduit près de son ordre de grandeur. Les compteurs de sa fenêtre initiale n’ont pas été capturés et l’attribution de chacune de ses 4 441 retransmissions reste indéterminée.

## Contre-épreuve sur la référence Community

Sur le banc Python de référence, l’unique variable est `rcvbuf 1048576` ajouté au pair 2 sur B1 et B2. Le noyau expose alors 2 097 152 octets de tampon effectif. Même binaire, même configuration des autres buffers et mêmes contrôles TLS, certificats, interfaces, routes et restitution. Le pair 1 reste à 212 992. Le contrôleur signé Rust est réservé aux mesures de configuration exacte d’origine. [Option OpenVPN](https://github.com/OpenVPN/openvpn/blob/v2.7.0/src/openvpn/socket.c)

| Séquence | Tampon récepteur pair 2 | Débit retour P4 (Mbit/s) | Rejets UDP du pair 2 | Retransmissions TCP |
| --- | ---: | ---: | ---: | ---: |
| A1 | 212 992 | 633,73 | 2 873 | 2 844 |
| B1 | 2 097 152 | 655,83 | 0 | 137 |
| A2 | 212 992 | 622,63 | 3 443 | 3 443 |
| B2 | 2 097 152 | 522,00 | 0 | 202 |

Dans le même sens physique par initiateur alternatif, passer de A à B ramène aussi les rejets UDP à zéro et les retransmissions de 2 804 / 2 308 à 338 / 169. Le récepteur non modifié du sens opposé continue d’enregistrer des rejets. Dans le retour `-R`, la médiane des retransmissions baisse de 3 143,5 à 169,5, soit 94,6 %. La dispersion du débit ne permet pas de conclure à un gain de débit. Les 137 et 202 retransmissions restantes dans B illustrent un coût TCP résiduel au-delà des rejets UDP observés.

Proposition au propriétaire OpenVPN. Vérifier si le fournisseur installé expose une configuration par socket bornée et en relit la valeur effective. Si un essai produit est retenu, limiter la valeur à un champ typé et approuvé du fournisseur, préserver les contrôles de configuration, le mode de confiance et le plafond mémoire par pair. Rejouer A1/B/A2 sur Windows natif puis une endurance multi-client, en corrélant rejets de réception, mémoire, débit utile et retransmissions. Comparer le premier niveau qui absorbe les rafales au coût CPU/RAM. Les valeurs 1 Mio demandé et 2 Mio effectifs sont les niveaux de la présente contre-épreuve Linux.

## Rejeu et provenance

Les paquets Ubuntu ont été téléchargés par `lab/native-protocols/download_packages.py` et leurs empreintes APT vérifiées, puis extraits dans un tmpfs privé. Les bibliothèques nécessaires ont été rendues visibles au chargeur dans un namespace de montages privé. Aucun paquet installé. Entrées utilisées : `iperf3 libiperf0 libsctp1 openvpn libpkcs11-helper1t64 libnl-genl-3-200`.

- iperf3 3.20 SHA-256 `41862b6f29d72eef193fe947d0f0451e377ea93374b3fe96b4808c64c7f3d4f6`
- OpenVPN 2.7.0 SHA-256 `06d101129eec1816fe2f79910c292a33da2779e06e073dbc4de295ad6dc93ff6`
- Contrôleur Rust SHA-256 `6b42777ad5dbe82918718053900340ba89917ab058a10cba47527ae046bef438`. Construction locale `cargo build --locked --offline --release --manifest-path crates/kvp-openvpn/Cargo.toml --features lab-tools --bin kvp-openvpn-active-lab`, dépendances préparées hors ligne depuis le cache déjà disponible. Pas de changement du crate.

Depuis un shell Linux LAB root aux bibliothèques disponibles, fournir l’exécutable OpenVPN absolu dans `KVP_OPENVPN_BINARY` et renseigner les empreintes des binaires locaux. Le banc crée les namespaces, restaure leurs ressources et vérifie aussi la photographie initiale du namespace appelant.

```bash
python3 -B lab/protocol-performance/measure_openvpn_linux.py --lab-only   --iperf "$iperf" --iperf-sha256 "$iperf_sha"   --rust-controller "$controller" --rust-sha256 "$controller_sha" --output "$receipt"
python3 -B lab/protocol-performance/measure_openvpn_linux.py --lab-only   --iperf "$iperf" --iperf-sha256 "$iperf_sha" --plan tunnel   --python-rx-buffer-kib 1024 --output "$reference_receipt"
```

Utiliser un nouveau reçu à chaque invocation. Les trois tours Rust utilisent les décalages d’ordre 0, 3 et 5. Les quatre tours Community enchaînent A1, B1, A2 et B2 avec `--plan tunnel` et alternent l’absence du paramètre `--python-rx-buffer-kib` et sa valeur 1024. Le CSV contient l’empreinte de chaque JSON local et les deltas utiles.
