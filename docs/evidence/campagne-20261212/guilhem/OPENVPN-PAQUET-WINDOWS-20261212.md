# Précontrôle du paquet OpenVPN Community Windows

Le 12 décembre 2026, le chemin `VerifiedCommunityPackage` accepte les épingles SHA-256 d’un paquet Community approuvé par l’opérateur. Il vérifie l’exécutable PE AMD64 et ses quatre DLL, leur signature Authenticode avec vérification de révocation depuis le cache système, et conserve les handles qui empêchent l’écriture et le renommage pendant le contrôle. Le dossier de qualification doit être privé et maîtrisé par l’opérateur. La sonde exécute uniquement `--version` dans un environnement borné. Aucun profil, secret ou argument libre n’est passé au fournisseur. Les prévols historiques réutilisent ces mêmes contrôles de fichier.

Le paquet Community 2.7.10-I001 et l’EXE correspondent aux empreintes publiées dans la [preuve de liaison](OPENVPN-LIAISON-MTLS-20261212.md). Le test opt-in a ouvert les cinq fichiers réellement extraits, observé le PID, la sortie normale du vrai programme et deux refus quand une épingle EXE ou DLL diverge. Aucun pilote installé, ni service, route ou configuration réseau modifié.

- `cargo test --locked --offline --manifest-path crates/kvp-openvpn/Cargo.toml --test windows_community_package -- --ignored --nocapture`, sans feature de banc. Un test natif réussi. Les champs environnement d’empreinte sont décrits dans le fichier de test et doivent provenir d’un paquet approuvé.
- `cargo test --locked --offline --manifest-path crates/kvp-openvpn/Cargo.toml --all-features`, code 0. Le test Community opt-in est ignoré lors de cette suite générale.

L’observation couvre le paquet et le démarrage du programme. L’activation d’un tunnel nécessite encore le profil signé, la preuve de session du fournisseur, le contrôle du pilote et des routes réelles.
