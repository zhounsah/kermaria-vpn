# Sprint 12.6 — adaptateur WireGuard Linux natif LAB_ONLY

## Périmètre

Travail dans le seul worktree `s12-wg-native-adapter`, branche
`codex/s12-wg-native-adapter`, base `597072e0ba58602928ee8c76d5ef55758db623f9`.
L'adaptateur Rust est un banc réutilisable à topologie fixe, séparé du trait
`Backend`, des grants fournisseur et de l'admission produit. Il ne configure
aucune interface préexistante. HOME.BZH, OpenVPN, NDIS et la phase 10E sont hors
périmètre. Aucun service, montage nommé ou paquet système n'est installé.

`LinuxLabPair` crée trois namespaces réseau anonymes par `unshare(CLONE_NEWNET)`
dans des threads terminés avant leur utilisation. Seuls leurs descripteurs
restent ouverts. Le thread appelant garde son namespace initial. Chaque enfant
entre dans le namespace cible par `setns` avant d'exécuter le descripteur épinglé
du binaire, avec environnement vidé, stderr neutralisé et core dumps interdits.
La création des interfaces WireGuard **et de leurs sockets UDP** intervient dans
les namespaces des pairs. Le comportement du namespace d'origine des sockets est
décrit dans la [documentation officielle WireGuard](https://www.wireguard.com/netns/).

La topologie reprend celle de `tests/native_wg_lab.py` : `kvpwa` et `kvpwb` dans
deux namespaces distincts, paire `kvpva`/`kvpvb` créée dans le troisième puis
déplacée vers les pairs. Le sous-réseau de transport est fixé à
`198.18.20.0/30`, les seules routes explicites sont les deux destinations de
tunnel `10.254.68.1/32` et `10.254.68.2/32`. Ces constantes sont exclusivement
accessibles par cette API LAB_ONLY ; aucun endpoint, préfixe, nom d'interface ou
commande arbitraire n'est accepté. Chaque namespace doit initialement contenir
uniquement `lo`, aucune route et aucun listener UDP. Aucune route hôte n'est
ajoutée. Le troisième namespace évite même une création transitoire de veth
dans le namespace hôte.

## Provenance, clés et propriété

Deux entrées existent : `start` exige un chemin `wg` protégé et une empreinte
indépendante ; `start_sealed` exige un descripteur régulier root, scellé contre
écriture, agrandissement, troncature et modification des sceaux, dont les octets
ELF correspondent à l'empreinte indépendante. `sealed_wg_image` prépare ce
descripteur à partir d'un artefact externe, sans faire confiance aux permissions
de cet artefact. Cette seconde voie permet le test sur drvfs sans affaiblir les
contrôles de chemins de l'observateur existant. Fournir l'empreinte calculée sur
un binaire inconnu ne constituerait aucune preuve de provenance.

Le parcours de chemin protégé, l'épinglage par descripteur et la capture bornée
de `linux_observer.rs` sont partagés. La lecture finale d'un chemin utilise aussi
`O_NONBLOCK` pour refuser un fichier spécial sans attendre son ouverture.
`ip`, `ss` et `ping` sont ouverts dans `/usr/bin` avec les mêmes contrôles root,
sans liens symboliques ni écriture groupe/autres ; ces outils installés et leurs
dépendances restent dans la base de confiance, sans revendication de signature
ou d'empreinte de distribution de ces trois outils.

Chaque entrée demande **deux opt-in exacts** : argument `"LAB_ONLY"` et variable
`KVP_WG_NATIVE_ADAPTER=LAB_ONLY`. Root et un module WireGuard déjà chargé sont
requis. L'adaptateur ne tente pas de charger le module.

Les clés privées sont produites exclusivement par le `wg genkey` vérifié, avec
stdout dirigé vers un memfd privé mode `0600`, taille exacte 45 octets et limite
de fichier du fils à 45 octets. Le memfd est ensuite scellé. `wg pubkey` reçoit
ce descripteur via stdin ; `wg set ... private-key /proc/self/fd/0` reçoit aussi
uniquement le descripteur. Les octets privés n'entrent ni dans les arguments,
ni dans les variables d'environnement, ni dans les captures du parent ou les
journaux. Aucun fichier de clé persistant n'est créé. Les handles de clés sont
fermés après configuration ou sortie d'erreur. Aucune garantie d'effacement de
swap, de mémoire noyau ou de résistance à root n'est revendiquée. Le choix des
commandes délègue entièrement la cryptographie à
[`wg` et WireGuard noyau](https://git.zx2c4.com/wireguard-tools/about/src/man/wg.8).

La propriété LAB est construite à la création : handle de namespace neuf,
ifindex, type de lien et marqueur aléatoire `ifalias` par interface. Les deux
interfaces WireGuard ajoutent la clé publique locale issue de `wg pubkey`, le
pair exact, AllowedIPs, endpoint et port attendus. Ces éléments publics sont
relus avant/après les observations de trafic et avant suppression. La paire veth
possède aussi ses ifindex, marqueurs et namespaces suivis après déplacement.
Un changement ou une lecture incertaine met l'objet en quarantaine persistante.
Ce contrôle n'est pas un bail global résistant à un administrateur concurrent ;
root, l'administration des montages et le noyau restent fiables par hypothèse.

## Démontage et erreurs

`close` rend une `TeardownEvidence` ou une erreur contenant les faits partiels.
La réussite exige simultanément :

- suppression des interfaces créées sous propriété encore valide ;
- retour de chaque namespace à sa baseline après activation de `lo` : liens,
  routes IPv4/IPv6 et listeners UDP ;
- fermeture des handles de namespace ;
- aucune référence visible aux namespaces dans les descripteurs des processus
  ou les namespaces de leurs threads, par inspection bornée de `/proc` ;
- liens, routes IPv4/IPv6 et listeners UDP hôte identiques à la baseline.

Tout namespace est enregistré avant le premier enfant qui l'observe. Une
baseline manquante ne peut pas passer pour une baseline restaurée. La capture
ordinaire est limitée à 65 536 octets et cinq secondes ; la sortie publique de
`pubkey` est limitée à 45 octets. Chaque commande de mutation est fixe. Le
parcours de `/proc` dispose d'un budget de 131 072 entrées inspectées ; une
lecture inaccessible, un budget épuisé ou une référence résiduelle donne une
preuve incomplète.

Sur erreur de processus, le lanceur existant demande l'arrêt et récupère
l'enfant de manière asynchrone. L'adaptateur conserve alors l'incertitude,
n'émet pas de suppression ciblée ni de retry destructif, ferme ses handles et
refuse toute preuve complète de rollback. Après perte de propriété, même
comportement : la fermeture des seuls handles détenus ne devient pas une preuve
de suppression sous bail. `Drop` tente le nettoyage mais ne publie aucune
réussite. `SIGKILL`, une panne noyau/hôte, un syscall non interruptible et des
références invisibles/concurrentes restent des limites ; les délais applicatifs
ne garantissent pas l'interruption d'un syscall noyau bloqué.

## Recette reproductible

Obtenir indépendamment le paquet Ubuntu exact indiqué dans `OBSERVATION.md`,
vérifier sa provenance et son empreinte avant extraction, sans installation.
Le test épingle les empreintes suivantes, sans redistribuer le binaire :

| Artefact | SHA-256 |
| --- | --- |
| `wireguard-tools_1.0.20250521-1ubuntu1_amd64.deb` | `e948f176ea0324252b7f07327becd1d5df14290ef4fafa392a9d41e96b0459c8` |
| ELF `usr/bin/wg` extrait | `8f29ae52cfbd6b394de57a867286cbf19fa4fdae1dbccbf683420511a95efcd4` |

Depuis la racine du worktree Linux/WSL, comme root dans le laboratoire autorisé :

```sh
export KVP_WG_NATIVE_ADAPTER=LAB_ONLY
export KVP_WG_LAB_BINARY="$PWD/crates/kvp-wireguard/artifacts/extracted/usr/bin/wg"
export CARGO_HOME=/mnt/c/Users/zhounsah/.cargo

cargo test --locked --offline --manifest-path crates/kvp-wireguard/Cargo.toml \
  --test linux_native_adapter -- --ignored --nocapture --test-threads=1

cargo test --locked --offline --manifest-path crates/kvp-wireguard/Cargo.toml \
  --lib real_partial_setup_rolls_back_and_ownership_loss_quarantines \
  -- --ignored --nocapture --test-threads=1

cargo test --locked --offline --manifest-path crates/kvp-wireguard/Cargo.toml
cargo fmt --manifest-path crates/kvp-wireguard/Cargo.toml -- --check
cargo clippy --locked --offline --manifest-path crates/kvp-wireguard/Cargo.toml \
  --lib -- -D warnings
```

Les deux nouveaux tests natifs sont ignorés par défaut. Sans root, module,
opt-in ou artefact exact, leur déclenchement explicite échoue ; il ne substitue
jamais un double à `wg`. Ils doivent être lancés séquentiellement pour que les
comparaisons de baseline hôte soient interprétables.

## Résultats du 6 novembre 2026

Voir les résultats confirmés et leur distinction natif/synthétique dans
[`OBSERVATION.md`](../crates/kvp-wireguard/OBSERVATION.md). La qualification produit demeure **NO-GO** :
politique actuelle, preuve de possession reliée à l'identité Kermaria, ancre
globale et sécurité Windows ne sont pas établies par cet adaptateur. Aucun
`Connected`, admission fournisseur, révocation produit ou déploiement Windows
ne découle de ces essais.
