# Observation WireGuard — LAB_ONLY

La source `WgHandshakeSource` interroge uniquement `wg show <interface> latest-handshakes`. Une ligne contient la clé publique du pair et son dernier handshake en secondes Unix ; zéro signifie aucun handshake rapporté. Le parseur refuse les résultats incomplets, les doublons et les bornes dépassées. Une réponse vide réussie est une observation vide ; une erreur reste indisponible. Aucun résultat ne prouve une session, une propriété, une révocation, une organisation ou une connexion. La provenance de l'exécutable et la protection de son chemin restent à vérifier par l'appelant. Aucun `dump` ni clé privée n'est demandé.

La documentation officielle décrit [wg show](https://git.zx2c4.com/wireguard-tools/about/src/man/wg.8) et l'[usage de wg sous Windows](https://git.zx2c4.com/wireguard-windows/about/docs/enterprise.md). WireGuard pour Windows est publié dans un [dépôt sous licence MIT](https://git.zx2c4.com/wireguard-windows/about/) ; le dépôt `wireguard-tools` comprend une [licence GPL v2](https://git.zx2c4.com/wireguard-tools/plain/COPYING) et ses fichiers peuvent comporter des mentions SPDX distinctes. Toute redistribution exige une revue des composants et de leurs licences exactes ; ce module ne redistribue aucun binaire WireGuard.

Prévol en lecture seule du 6 novembre 2026 : `wg.exe` absent du PATH et des deux chemins usuels Program Files, aucune entrée WireGuard trouvée dans les clés de désinstallation interrogées ni service WireGuard observé ; `wg` absent du PATH WSL. Cette recherche ne prouve pas l'absence d'une copie ailleurs. Aucune provenance, signature ou version de binaire installé n'a donc été vérifiée. La VM DEV n'a pas été inspectée dans ce chantier. Aucun peer ou tunnel n'a été créé et aucune production n'a été modifiée.

## Prévol LAB_ONLY du 6 novembre 2026 — absence de binaire

Sous Ubuntu WSL 26.04.1, `wg` n'était pas présent dans le PATH et le paquet `wireguard-tools` n'était pas installé. L'index Ubuntu local annonce `1.0.20250521-1ubuntu1` (amd64, SHA-256 du paquet `e948f176ea0324252b7f07327becd1d5df14290ef4fafa392a9d41e96b0459c8`). La signature de l'InRelease a été vérifiée avec le trousseau Ubuntu local et le SHA-256 de l'index Packages local correspondait à cet InRelease. La création d'un espace réseau isolé temporaire a été possible (`unshare --net -- true`).

Le téléchargement `apt-get download` du paquet exact a échoué : dépôt Ubuntu injoignable depuis WSL. Aucun paquet n'a été installé ni binaire qualifié. La licence et la provenance du paquet effectif n'ont donc pas été vérifiées, et `wg --version` ainsi que `wg show` sur interface inexistante n'ont pas été exécutés. L'isolation observée ne constitue pas une qualification du datapath ni de l'environnement DEV Windows.

L'API `observe_consistent` compare deux observations bornées et refuse toute différence ou erreur ; deux instantanés identiques ne prouvent ni atomicité, ni propriété, ni origine, ni état futur. Les tests de cette API sont sur doubles, sans binaire WireGuard. L'admission reste fermée et aucun peer ou interface n'est créé.

## Qualification `wg` Ubuntu en lecture seule — 6 novembre 2026

L'hôte DEV a téléchargé depuis `https://archive.ubuntu.com/ubuntu/pool/main/w/wireguard/wireguard-tools_1.0.20250521-1ubuntu1_amd64.deb` le paquet exact annoncé par l'index Ubuntu préalablement vérifié. SHA-256 du paquet : `e948f176ea0324252b7f07327becd1d5df14290ef4fafa392a9d41e96b0459c8` ; il correspond à l'index Packages dont le SHA-256 `92eb335c0ed27983d41a5a0efdf0edce3e67bfa34e8e987af9df260ca72d9bf9` correspondait à l'InRelease dont la signature a été vérifiée avec le trousseau Ubuntu local. Métadonnées : `wireguard-tools`, `1.0.20250521-1ubuntu1`, amd64, source `wireguard`.

Le paquet extrait, sans installation, indique GPL-2 pour les fichiers généraux et des licences distinctes pour certains composants : la notice de copyright du paquet fait foi pour une éventuelle redistribution. Le binaire Linux `wg` extrait a pour SHA-256 `8f29ae52cfbd6b394de57a867286cbf19fa4fdae1dbccbf683420511a95efcd4`. Il n'est pas livré dans ce dépôt.

Dans un namespace réseau WSL distinct sans routes IPv4 ou IPv6, `wg --version` a retourné `wireguard-tools v1.0.20250521` ; `wg show kvpabsent12 latest-handshakes` a retourné le code 1 et une sortie standard vide. Le test `tests/wg_real_interop.rs`, ignoré par défaut, répète ce contrôle et vérifie que l'observateur retourne `Unavailable`. Il utilise une source de test Linux, car `WgHandshakeSource` et le lanceur produit sont Windows : ce n'est pas une qualification de l'exécutable ou de l'adaptateur Windows.

Exemple de relance après avoir obtenu et vérifié indépendamment le même binaire dans un chemin LAB protégé appartenant à root :

```sh
unshare --net -- env KVP_WG_INTEROP_LAB_ONLY=1 KVP_WG_INTEROP_BIN=/chemin/lab/usr/bin/wg \
  CARGO_HOME=/mnt/c/Users/zhounsah/.cargo CARGO_TARGET_DIR=/chemin/lab/cargo-target \
  cargo test --locked --offline --manifest-path crates/kvp-wireguard/Cargo.toml \
  --test wg_real_interop -- --ignored
```

Le test refuse un namespace identique à celui de PID 1, des routes présentes, une interface de test existante, un chemin non protégé ou un hash différent. Il suppose fiables le compte root, l'hôte, les exécutables système `ip` et `timeout`, et les métadonnées locales. Aucun peer, interface, clé, tunnel ou service n'a été créé ; aucune production n'a été modifiée. La présence d'un véritable échange WireGuard ou la validité du plan de données restent non prouvées.

## Essai natif Linux et démontage corrélé — 6 novembre 2026

L'essai précédent avait retourné code 1 sans indiquer le contrôle en échec : il est impossible de déterminer sa ligne exacte à partir de sa sortie. Sa condition exigeant zéro route IPv4 dans toutes les tables après avoir activé `lo` était toutefois erronée. Un diagnostic séparé, sans WireGuard, a observé 0 route IPv4 initialement puis 3 routes locales de boucle après activation de `lo`. Cette condition explique plausiblement l'échec mais ne prouve pas rétrospectivement qu'elle en fut la cause unique.

Un nouveau critère a été exécuté sous Ubuntu WSL, noyau `6.18.33.2-microsoft-standard-WSL2`, module WireGuard déjà chargé, `wg` Ubuntu `1.0.20250521-1ubuntu1` vérifié (SHA-256 binaire `8f29ae52cfbd6b394de57a867286cbf19fa4fdae1dbccbf683420511a95efcd4`). Trois namespaces réseau anonymes distincts ont été utilisés : deux pairs et un espace de création de la paire veth. Les clés ont été produites exclusivement dans un répertoire privé en tmpfs, sans affichage. Aucune configuration HOME.BZH n'a été utilisée.

Pour les interfaces `kvpwa` et `kvpwb`, les horodatages de handshake et les compteurs RX/TX ont été comparés en mémoire aux clés publiques opposées ; les handshakes des deux pairs et le trafic ICMP bidirectionnel ont réussi. Les identifiants de l'exécution finale étaient `net:[4026532209]`, `net:[4026532285]` et `net:[4026532348]` ; ils sont éphémères, pas des identifiants de production.

Après suppression des deux interfaces WireGuard et de la paire veth, chaque namespace a été comparé à sa baseline prise après activation de la boucle : une interface, routes IPv4/IPv6 et sockets UDP identiques à cette baseline, aucune interface WireGuard. Les processus de maintien ont été arrêtés, les descripteurs fermés, et une inspection locale de `/proc` n'a trouvé aucune référence aux trois namespaces. Les snapshots des routes IPv4/IPv6 et des sockets UDP de l'hôte WSL, conservés en mémoire, étaient identiques avant/après. Le répertoire temporaire de clés a été supprimé. L'essai final a retourné code 0 ; un deuxième essai du script initial a été lancé involontairement après une erreur d'écriture, et avait lui aussi obtenu ces contrôles au vert.

Le test opt-in `tests/native_wg_lab.py` est distinct de la suite de fixtures ; il n'est jamais lancé par `cargo test`. Il nécessite root dans WSL, le module déjà chargé, `/tmp` en tmpfs, les outils système `unshare`, `nsenter`, `ip`, `ss`, `ping`, et le binaire `wg` Ubuntu qualifié sous un chemin protégé. Exemple :

```sh
KVP_WG_NATIVE_LAB_ONLY=LAB_ONLY KVP_WG_LAB_BINARY=/chemin/lab/usr/bin/wg \
  python3 crates/kvp-wireguard/tests/native_wg_lab.py
```

Le script refuse l'absence d'opt-in ou un hash différent. Sur erreur ou signal gérable, il ferme les handles et tente la suppression des fichiers temporaires ; aucun test n'est une garantie absolue contre SIGKILL, panne du noyau/hôte, processus privilégié concurrent ou références noyau non visibles dans `/proc`. Une telle incertitude doit rester un échec de qualification. L'inspection de `/proc` et les snapshots sont bornés à l'environnement WSL observé ; ils ne constituent pas une qualification Windows, de l'adaptateur Kermaria, de la révocation, ni d'un réseau HOME.BZH.
