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

## Observateur Linux sur pair actif — 6 novembre 2026

`LinuxObserver` est une source LAB_ONLY en lecture seule. Il ouvre le binaire `wg` par des descripteurs sans suivre de lien symbolique, vérifie propriétaires et permissions des composants du chemin et compare son SHA-256 à une valeur fournie par une configuration de confiance. Le descripteur du binaire et celui du namespace sont conservés ; la lecture est bornée à cinq secondes et 65 536 octets. L'exécution se limite à `wg show <interface> latest-handshakes`. Root, le noyau, les montages et la provenance de l'empreinte restent dans la base de confiance.

Le contrôle de propriété externe est appelé avant et après la lecture. Une clé publique présente donne uniquement `Present` ; absence, sortie invalide, perte de propriété ou changement de namespace donne `Quarantine`, persistant pour cette instance. Un timeout ou une erreur de processus empoisonne également l'instance. `Present` ne prouve ni identité de principal, politique, admission, révocation, handshake récent ni connectivité. Le test de namespace distinct de PID 1 ne suffit pas à prouver l'isolation LAB ; l'appelant doit l'établir indépendamment. Une interruption d'un processus noyau non interruptible peut laisser un thread de récupération en attente ; aucun résultat positif n'en découle.

Le banc `tests/native_wg_lab.py`, toujours opt-in et hors `cargo test`, accepte en plus `KVP_WG_OBSERVER_PROBE` et `KVP_WG_OBSERVER_SHA256`. Le programme `examples/lab_observer_probe.rs` sert uniquement de sonde, avec un double de propriété LAB, et reçoit la clé publique par son entrée standard sans l'afficher. Avant son exécution le banc vérifie le chemin et l'empreinte du programme. Il est possible de le construire avec `cargo build --example lab_observer_probe`, puis de placer le binaire dans un répertoire LAB protégé appartenant à root et de fournir son SHA-256 ; le même binaire `wg` officiel et les mêmes prérequis de nettoyage que la section précédente restent obligatoires.

Exécution native WSL du 6 novembre : `wg` Ubuntu au SHA-256 `8f29ae52cfbd6b394de57a867286cbf19fa4fdae1dbccbf683420511a95efcd4`, interfaces `kvpwa`/`kvpwb`, deux handshakes corrélés et trafic ICMP bidirectionnel. L'observateur Rust a retourné `Present` pour le pair opposé sur `kvpwa` dans `net:[4026532209]` ; le contrôle de propriété était un **double LAB**, pas un bail réel. Le banc a ensuite vérifié le retour des trois namespaces à leurs baselines, l'absence de références de namespace détectées dans `/proc`, la suppression des clés temporaires et les routes/sockets UDP WSL hôte inchangés. Cette preuve n'établit aucune admission, révocation ni intégration au moteur Kermaria ou à Windows.

Vérifications de ce chantier : le premier `cargo test` complet a échoué dans le test préexistant `replay_guard::tests::failed_anchor_after_sync_poison_and_restart_refuse` lors d'une réouverture de journal ; sa cause n'a pas été établie. Une relance ciblée de ce test puis une relance de la suite complète ont réussi (29 tests unitaires et 6 tests d'intégration ; l'interop séparée reste ignorée). Clippy strict a réussi. Ces tests ne remplacent pas le bail de propriété, l'ancrage ou une qualification de production.

Exemple de déclenchement explicite après construction de la sonde et placement des deux binaires dans un répertoire LAB root protégé :

```sh
KVP_WG_NATIVE_LAB_ONLY=LAB_ONLY \
KVP_WG_LAB_BINARY=/chemin/lab/usr/bin/wg \
KVP_WG_OBSERVER_PROBE=/chemin/lab/lab_observer_probe \
KVP_WG_OBSERVER_SHA256="$(sha256sum /chemin/lab/lab_observer_probe | cut -d ' ' -f1)" \
python3 crates/kvp-wireguard/tests/native_wg_lab.py
```

## Observateur Windows gardé — LAB_ONLY

`WindowsObserver` raccorde `WgHandshakeSource` à deux autorités externes obligatoires : `Ownership` doit établir un bail exclusif sur l'instance d'interface, l'organisation et la clé publique, et `ExecutableAuthority` doit authentifier l'exécutable `wg.exe` et protéger son chemin, ses dépendances et son exécution contre toute substitution pendant toute la durée de la lecture. Chaque autorité est interrogée avant et après `wg show <interface> latest-handshakes`. Une simple comparaison ponctuelle ne constitue pas un verrou ni une preuve de provenance ; aucune implémentation réelle de ces autorités n'est fournie par cette crate. La source utilise le lanceur Windows existant : cinq secondes au plus, capture limitée à 65 536 octets, stderr et entrée standard neutralisés. Aucun `dump`, appel de mutation ou journal de sortie n'est ajouté.

`Present` indique uniquement que la clé publique figure dans une réponse valide sous les deux baux. Absence, erreur, données invalides, perte de bail ou provenance incertaine donnent `Quarantine`, persistant pour cette instance. Même une réponse positive ne prouve ni appartenance intrinsèque de l'interface, ni admission, identité, connectivité, politique courante ou révocation. La création du wrapper ne prouve pas la confiance du binaire ; le fournisseur des autorités doit refuser s'il ne peut pas empêcher les courses de substitution et les reconfigurations concurrentes. L'environnement d'exécution, les DLL et le contexte privilégié font partie de sa responsabilité. Le seul nom `wg.exe` ou une signature non vérifiée ne suffisent pas.

Les tests de logique utilisent des doubles. Le test Windows `fake_windows_process_output_and_failures` emploie un processus système simulant une sortie publique ; ce n'est pas un binaire WireGuard et il ne touche aucune interface. Les tests existants du lanceur simulent aussi timeout, erreur et dépassement de taille. Au prévol de ce chantier, aucun `wg.exe` n'a été trouvé dans le PATH ou aux deux emplacements usuels de Program Files ; aucune preuve native Windows de `wg.exe`, aucun bail réel, tunnel ou datapath ne sont revendiqués.

Dans ce chantier, la suite WSL sous Rust 1.88 a réussi ; les tests Windows n'ont pas pu être exécutés : la compilation GNU s'est arrêtée sur `dlltool.exe` absent du PATH. Le test de faux processus Windows reste donc à qualifier sur une chaîne complète. Aucun refus d'exécution n'a été contourné.

## Binding fournisseur signé et preuve de possession

`provider_binding::verify_provider_binding` compare la clé publique et les routes exactes du pair au grant fournisseur signé, au certificat et à la politique courante, et exige le registre d'unicité globale externe décrit dans `crates/kvp-policy/PROVIDER_GRANTS.md`. Le résultat est un candidat informatif, sans permission de configuration ni d'admission. Les routes et DNS restent ceux du grant fournisseur signé ; aucune clé privée n'est acceptée. Les tests du registre utilisent uniquement un double.

`wg show ... latest-handshakes` expose une clé publique et un horodatage d'état : la présence seule est une configuration et même un horodatage non nul ne lie pas cryptographiquement l'échange à un défi du vérificateur, au certificat Kermaria, à la politique courante ou à une propriété d'interface attestée. Une sortie peut être périmée ou non fiable. L'API `attest_handshake_possession` retourne donc systématiquement `HandshakePossessionUnavailable`, y compris pour un horodatage récent. Aucun handshake ou datapath natif n'a été testé dans ce lot ; l'admission reste fermée tant qu'une preuve officielle adaptée et ses autorités ne sont pas effectivement établies.

## Régression du plan fournisseur corrigée

Le test LAB_ONLY du planificateur serveur utilise un grant QUIC signé, une session mTLS locale et un inventaire de ressources fourni par un double pour exercer le chemin positif `candidate`. Un second grant WireGuard signé, muni d'une clé publique et présent dans le même inventaire simulé, reste refusé avec HTTP 403 en l'absence d'un registre global de clés et d'une preuve de possession ; le test vérifie que ce refus n'ajoute pas de candidat au journal. Aucun backend ni admission de pair WireGuard n'est exercé par ce scénario. L'appel serveur à `authorize_provider` reste fermé pour WireGuard.

## Fixture d'exécution épinglée — concurrence Linux

La relance de l'ancien test a observé un échec de `spawn` avec errno 26 (`ETXTBSY`). Une expérience séparée et contrôlée a ouvert en écriture une copie LAB de `/usr/bin/true`, fait hériter le descripteur `CLOEXEC` par un fils entre `fork` et sa sortie, puis fermé le descripteur du parent : le lancement via le descripteur épinglé est refusé avec `ETXTBSY` tant que le fils détient l'écriture, et réussit après sa fermeture. Cela démontre un mécanisme suffisant pour l'échec observé, sans tracer rétrospectivement le détenteur exact lors de la campagne pilote.

La copie du binaire de fixture est désormais effectuée par un processus de test dédié, terminé avant calcul de l'empreinte et ouverture épinglée ; les processus lancés parallèlement par le parent ne peuvent hériter de son descripteur d'écriture. Le test continue à vérifier l'empreinte et à exécuter exactement le descripteur épinglé. Aucun binaire WireGuard n'est livré ou remplacé. Le lanceur produit ne réessaie pas et ne contourne pas `ETXTBSY` : une erreur de lancement reste une quarantaine. Les essais concernés utilisent `/usr/bin/true`, pas un backend WireGuard ni une admission native.

Validation WSL sur ce correctif : **47 tests unitaires et 7 tests d'intégration réussis**, test d'interop natif ignoré ; **200 exécutions de la suite unitaire complète à 16 threads**, sans exclusion ni retry, ont ensuite réussi. L'essai contrôlé utilise des fichiers temporaires LAB et ne prouve pas l'état d'un `wg` installé sur un autre hôte.

## Sprint 12.6 — adaptateur natif Linux borné, 6 novembre 2026

`linux_lab_adapter::LinuxLabPair` est maintenant un adaptateur **LAB_ONLY** à
topologie fixe, distinct du backend produit. Il crée ses trois namespaces
anonymes, ses deux interfaces WireGuard et sa paire veth ; aucune interface
existante n'est adoptée. Les seules routes explicites sont les deux destinations
de tunnel `/32` dans les namespaces des pairs. Les commandes ne sont jamais
exécutées dans le namespace hôte pour une mutation. Le binaire `wg` externe est
vérifié par SHA-256 puis exécuté par son descripteur épinglé ; une entrée par
memfd scellé permet de vérifier un artefact provenant de drvfs sans assouplir les
contrôles des chemins protégés. Le lanceur borné et le parcours de provenance
existants sont réutilisés. Les clés privées restent dans des memfd `0600`,
générés et consommés par `wg`, sans argv secret, capture privée ou fichier
persistant. Argument et variable d'environnement `LAB_ONLY` sont obligatoires.

La propriété LAB vérifie namespace neuf, ifindex, type et marqueur aléatoire de
lien, clé publique locale, pair, AllowedIPs, endpoint et port. La veth a ses
propres identifiants suivis. Perte de propriété ou processus incertain entraîne
une quarantaine persistante, sans suppression ciblée ni preuve de rollback
complète. Ce contrôle n'est pas une autorité d'admission, un bail global ou une
protection contre root concurrent. La recette, les hypothèses et les limites de
démontage sont décrites dans le [rapport Sprint 12.6](../../docs/SPRINT12_6_WG_NATIVE_ADAPTER.md).

**Exécution native observée :** Ubuntu WSL 26.04.1 LTS, root, noyau
`6.18.33.2-microsoft-standard-WSL2`, module WireGuard déjà chargé, Rust/Cargo
`1.93.1`. Le paquet exact a été téléchargé depuis l'URL Ubuntu consignée plus
haut, uniquement dans les artefacts ignorés du worktree, extrait sans
installation. SHA-256 du `.deb` :
`e948f176ea0324252b7f07327becd1d5df14290ef4fafa392a9d41e96b0459c8` ; de l'ELF
`wg` : `8f29ae52cfbd6b394de57a867286cbf19fa4fdae1dbccbf683420511a95efcd4`.
Ces valeurs correspondent aux empreintes indépendantes déjà qualifiées dans ce
document ; la chaîne InRelease n'a pas été renouvelée dans ce sprint.

| Essai | Résultat réellement observé |
| --- | --- |
| `tests/linux_native_adapter.rs::real_kernel_pair_traffic_and_verified_teardown` | Code 0 ; deux handshakes corrélés aux pairs opposés, compteurs RX/TX non nuls et ICMP OS 2/2 dans les deux sens. Baselines des trois namespaces restaurées, handles fermés, aucune référence de namespace détectée dans les processus/threads, baseline des liens/routes/listeners UDP hôte inchangée. |
| `linux_lab_adapter::tests::real_partial_setup_rolls_back_and_ownership_loss_quarantines` | Code 0 ; quatre arrêts injectés après namespaces, clés, underlay et première interface, avec rollback vérifié sur les vrais objets noyau. Puis altération réelle du marqueur et suppression réelle du pair : quarantaine dans les deux cas ; `namespace_baselines_restored=false`, handles libérés, aucune référence détectée et hôte inchangé. Aucun succès de suppression sous propriété n'est revendiqué dans ces deux cas. |
| `cargo test --locked --offline --manifest-path crates/kvp-wireguard/Cargo.toml` | Code 0 ; 51 tests unitaires et 7 tests d'intégration réussis. Trois tests natifs ignorés par défaut : les deux nouveaux tests et l'ancien interop en lecture seule. Cette suite standard ne prouve pas un tunnel. |
| `cargo fmt --manifest-path crates/kvp-wireguard/Cargo.toml -- --check` | Code 0. |
| `cargo clippy --locked --offline --manifest-path crates/kvp-wireguard/Cargo.toml --lib -- -D warnings` | Code 0. |
| `cargo clippy --locked --offline --manifest-path crates/kvp-wireguard/Cargo.toml --test linux_native_adapter -- -D warnings` | Code 0. |

Les deux tests natifs ont été déclenchés séparément, avec opt-in explicite et
`--ignored --nocapture --test-threads=1` : leurs résultats sont des observations
Linux réelles. Les arrêts de création sont des fautes injectées sur de vrais
objets, pas des doubles WireGuard. Les tests de parseur, sceaux, registre et
politique de la suite standard restent des vérifications logiques/synthétiques.
`tests/native_wg_lab.py` n'a pas été relancé : la topologie a été reprise, le
nouveau critère est le cycle de vie de l'adaptateur Rust et ses contrôles de
propriété. Aucun essai Windows natif n'a été exécuté.

Clippy 1.93.1 sur **toutes** les cibles avec `-D warnings` reste bloqué par deux
diagnostics présents dans la base `597072e` et laissés intacts :
`large_enum_variant` dans `src/lab_key_registry.rs:838` et `drop_non_drop` dans
`tests/provider_binding.rs:161`. Le contrôle complet passe avec les deux
exceptions explicites `-A clippy::large_enum_variant -A clippy::drop_non_drop` ;
ce résultat n'est pas présenté comme un Clippy toutes cibles strict réussi.

**Admission produit toujours fermée.** Cet essai ne prouve ni politique actuelle,
preuve de possession liée à l'identité Kermaria, ancrage global, révocation
produit, ni sécurité/qualification Windows. Aucun `Connected` fournisseur,
service Windows, réseau HOME.BZH, OpenVPN ou essai de phase 10E n'a été activé.
