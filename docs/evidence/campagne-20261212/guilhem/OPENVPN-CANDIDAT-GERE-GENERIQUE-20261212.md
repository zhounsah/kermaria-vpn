# OpenVPN · parcours candidat Windows sur les mécanismes gérés existants

La compilation C# explicite `KVP_OPENVPN_CANDIDATE` raccorde le fournisseur Community au Host existant, au courtier mTLS/Kerberos, à l’Agent et à la sélection native du Web. La compilation standard refuse le protocole. Dans le candidat, aucune sélection n’apparaît sans la configuration protégée de l’administrateur. Le Host requiert un rôle Community dédié avec une inscription épinglée, conserve la baseline WFP et utilise les mêmes droits et baux. Aucun rôle supplémentaire ni fournisseur actif par défaut.

## Prévol générique du candidat

- Construire le binaire serveur Rust avec `--features community-worker`. Construire le travailleur du client avec `cargo build --locked --offline --manifest-path crates/kvp-openvpn/Cargo.toml --features community-worker --bin kvp-openvpn-client-worker`. Compiler Host, API, Agent et console client compatibles avec `-p:DefineConstants=KVP_OPENVPN_CANDIDATE`. Leur signature et le conditionnement relèvent de l’intégrateur.
- Dans la configuration protégée du Host, choisir explicitement Community en tant que seul fournisseur dédié. `OpenVpnRegistrationSha256` épingle `openvpn-provider.json` dans le répertoire d’état de ce Host. L’inscription choisit le travailleur, le paquet Community, le profil, l’écoute, la liaison TAP approuvée et les fichiers publics CA/CRL. Les chemins et identités viennent de l’administrateur. Le Host compare les empreintes des fichiers et la configuration reçue.
- Le serveur peut produire les octets du profil attendu avec l’opération privée `--community-server-profile` du binaire Rust. Envoyer sur son stdin un document UTF-8 préfixé par sa longueur little-endian sur quatre octets. Les champs sont `listen`, `gateway`, `prefixLength`, `tapGuid`, `localCertificateThumbprint`, `clientCa`, `clientCrl`. Les fichiers publics portent `path` et `sha256`. L’opération produit les octets du profil et ne lance pas Community.
- Le plan client est un fichier protégé `openvpn-provider-<id du profil>.json` sous le répertoire de profils existant. Il choisit le travailleur, le paquet Community, la carte TAP, le certificat machine, les CA/CRL et le dossier privé de travail. L’identité effective, les droits et le certificat serveur restent liés aux enveloppes signées à la connexion.

Après ON, le Host doit avoir constaté le pair réel avant le bootstrap, puis confirmer le bail mTLS via le TAP avant le permis de données. Le banc relève le même CID, PID et FILETIME, le GUID et le LUID, la route, les filtres WFP, le trafic dans les deux sens et les refus des mauvais certificat, stage, route ou droit. OFF ferme les filtres avant le processus, puis restitue le TAP et les fichiers détenus. Un écart garde le refus et demande un reçu de restitution. Voir aussi la [preuve du pair dans le tunnel](OPENVPN-CONFIRMATION-MTLS-TUN-20261212.md).

## Vérification de source

Les builds Host, API et Agent en variante candidate réussissent. Les suites Host standard et candidate passent respectivement 169 et 170 assertions, et les deux builds client géré passent 154 assertions. La variante standard refuse l’inscription OpenVPN, la variante candidate refuse l’absence de plan protégé et l’association avec un rôle mixte. L’opération Windows de rendu a réellement produit un profil valide et refusé un GUID de carte invalide, sans lancer un serveur. Le build TypeScript et Vite passe.

Aucun scénario Windows actif ni artefact signé issu de cette variante n’est qualifié ici. Cette variante est hors du couple signé retenu pour la recette commune.
