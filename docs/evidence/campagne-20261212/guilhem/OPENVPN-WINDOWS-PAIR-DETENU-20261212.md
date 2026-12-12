# OpenVPN Community Windows · processus détenu et pair relu

À la suite de `eed1480f`, le composant Windows `community-runtime` réutilise la création atomique dans un Job, l’exécutable et les dépendances épinglés, le listener loopback exclusif, le mot de passe éphémère à DACL protégée, le contrôle du PID de la connexion et la barrière HOLD. Le précontrôle relit le profil exact, la CA et la CRL épinglées. L’adresse, le port, l’interface et la sélection du certificat local viennent d’une configuration explicite. Le réglage Windows `cryptoapicert THUMB` sélectionne la clé **locale**. Le certificat du pair est lu dans le canal Community. [Sélection dans le magasin Windows](https://github.com/OpenVPN/openvpn/blob/v2.7.10/doc/man-sections/windows-options.rst)

Le serveur n’ouvre qu’un client et ne sélectionne aucun pool dynamique. L’adresse associée au stage est imposée à l’autorisation. Le composant exige ensuite les notifications `ESTABLISHED` et `ADDRESS` primaires pour le même CID, le même certificat et la même IPv4, puis relit la ligne unique dans `status 3`. Un changement ferme le Job. La preuve exportable contient le CID, le KID, l’empreinte du pair, l’IPv4, les compteurs, le PID et l’heure de création du processus. Le GUID, le LUID et les droits WFP doivent être vérifiés au Host avant la permission de données. Le composant n’est pas branché à la sélection commerciale.

## Vérification

- Windows `cargo test --locked --offline --manifest-path crates/kvp-openvpn/Cargo.toml --features community-runtime --lib --quiet` passe 12 tests, deux opt-in sont ignorés. `--all-features --lib` passe 60 tests, trois opt-in sont ignorés.
- `cargo test --locked --offline -p kvp-openvpn-readonly --quiet` passe 5 tests de lecture. Le build du serveur TLS Windows avec `lab-tools` réussit.
- Community 2.7.0 sur WSL isolé réexécute les trois refus et le positif. Le positif force `10.253.0.17` sans pool dynamique, observe les deux événements et la ligne `status 3`, reçoit deux ICMP par sens et revient aux baselines. Ce contrôle exerce les échanges réels, la sélection d’adresse et le lecteur Rust. La sélection CNG/TAP et le Job avec Community sous Windows restent à exercer sur un banc dédié.

## Point d’intégration

L’option qui réutilise le mieux le Host est un mode de travail privé du binaire Rust déjà livré, appelé depuis le courtier avec des flux détenus et bornés, comme l’aide IPsec actuelle. Le Host vérifie l’interface et le bootstrap WFP dans son processus, puis acquitte le contexte exact avant l’autorisation Community. Une liaison intra-processus à une bibliothèque Rust signée éliminerait le canal IPC et ajouterait une ABI et un artefact natif à maintenir. Dans les deux cas, le contrôle WFP et la confirmation de données restent dans le Host.
