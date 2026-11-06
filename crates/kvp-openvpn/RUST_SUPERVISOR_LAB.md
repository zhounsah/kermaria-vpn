# OpenVPN Linux : cycle de vie Rust maintenu en HOLD

> Incrément Windows du 6 novembre : [prévol Rust de l'image avant lancement](WINDOWS_RUST_HELD_20261106.md).
> Épinglage des ancêtres et Authenticode natif testés ; aucun lancement Community
> ni HOLD Rust Windows acquis. Les preuves Linux ci-dessous restent distinctes.

> Contrat du chemin HOLD, conservé. Le chemin positif de banc ajouté après
> `fca8da3` partage ces primitives, avec signature et configuration restrictive
> supplémentaires ; voir [RUST_ACTIVE_LAB.md](RUST_ACTIVE_LAB.md). Les limites
> et résultats ci-dessous restent ceux de la qualification HOLD historique.

Base : `6d7bdc962a88b56efe078ada336fbe3358c9183d`, branche
`codex/s12-openvpn-rust-lab`, worktree distinct `BuildRuns/s12-openvpn-rust-lab`.
Périmètre : `crates/kvp-openvpn/**` uniquement ; le pilote n'est pas modifié.

## Code réellement partagé

`supervisor::supervise` et `supervisor::HeldBackend` utilisent désormais le même
`supervisor/lifecycle.rs`. Lancement, acceptation, provenance, échanges,
délais et arrêt sont exécutés par Rust, sans contrôleur management Python.

- Exécutable ouvert sans suivre de lien final, conservé ouvert et exécuté par
  `/proc/self/fd/N`. Périphérique/inode recontrôlés sur `/proc/PID/exe`.
  Fichiers inscriptibles par groupe/autres refusés.
- Configuration régulière, possédée par l'UID effectif, sans écriture
  groupe/autres, copiée avec borne de 64 Kio dans un memfd scellé.
  `F_SEAL_WRITE/GROW/SHRINK/SEAL` empêchent sa modification ultérieure.
  Seul ce FD perd CLOEXEC dans l'enfant ; le parent conserve CLOEXEC.
  Environnement réduit à PATH/LC_ALL, stdin/stdout/stderr nuls, aucun shell.
  Les ouvertures de configuration/image sont non bloquantes avant contrôle du
  type régulier : une FIFO sans écrivain ne bloque pas le prévol.
- Socket Unix dans un répertoire créé en 0700 sous parent privé vérifié.
  `SO_PEERCRED` exige l'UID effectif et le PID de l'enfant direct détenu ;
  `/proc/PID/ns/net` correspond au namespace épinglé avant lancement.
- `HeldBackend::launch` attend HOLD valide, avec seulement INFO auparavant,
  lignes/nombre/délai bornés. `observe` réutilise les vrais décodeurs Rust
  `version_probe::query` et `state_probe::query`, sur le même BufReader.
- Provenance recontrôlée avant/après échanges. Lectures bornées de `fdinfo`
  et des tables UDP/UDP6/TCP/TCP6 refusant un handle TUN ou une socket IP détenue
  par cet enfant en HOLD. Les sockets des autres processus ne lui sont pas
  imputées. Ces lectures sont des photographies, pas une observation atomique.
- `idle_timeout` est désormais un **budget absolu du canal**, commencé à
  l'acceptation, jamais renouvelé par trafic ou requête. Chaque syscall utilise
  le temps restant. Délai de démarrage séparé ; nom historique du champ conservé.
- Toute erreur d'observation consomme la session et arrête/récolte l'enfant.
  `stop` ferme le canal, tue si nécessaire, récolte, puis supprime uniquement
  socket et répertoire dont inode/périphérique correspondent. Une substitution
  rend une erreur et laisse les objets en place ; aucun nettoyage récursif.
  L'événement `Stopped` signifie désormais que ces étapes ont réussi.
- Hook post-fork sans allocation : `PR_SET_PDEATHSIG(SIGKILL)` et contrôle du
  parent. Ce signal dépend du thread créateur. Exécutables privilégiés,
  changement de credentials, descendants et crash de l'hôte restent hors garantie.
  Drop tente le nettoyage ; seul `stop` en rend le résultat.

Aucun flux brut ni commande arbitraire n'est public. Il n'existe aucune méthode
de libération de HOLD, capacité positive, booléen `allow` ou feature transformant
une fixture en autorité. `lab-probe` compile un outil d'observation ;
`test-backend` reste réservé au faux exécutable.

## États et frontières de preuve

| Observation | Acquis | Ne prouve pas |
|---|---|---|
| HOLD | Message du backend détenu sur canal vérifié | Identité client/politique ou autorisation de libérer HOLD |
| Image/netns/PID/UID | Provenance locale observée | Authenticité cryptographique ou résistance à root/même UID |
| Memfd scellé | Octets ensuite immuables | Sémantique sûre, signature ou sûreté des fichiers référencés |
| Version/state | Version déclarée 2.7.8, INITIAL ou CONNECTING | Session VPN ; le vrai 2.7.8 déclare CONNECTING en HOLD |
| `NoTunOrInetSocketObserved` | Absence observée de handle TUN/socket IP de l'enfant | Exhaustivité atomique ou contrôle continu |
| `stop` réussi | Enfant récolté et objets propres retirés | Drainage de datapath actif ou reprise après crash |

`HeldBackend` n'a pas de watchdog indépendant si l'appelant le conserve sans
requête. Le budget est contrôlé à chaque opération ; Drop/stop restent requis.
`supervise` lit en continu et atteint son échéance même sous flux continu.
Ce cycle LAB_ONLY ne constitue pas un service permanent de révocation.

## Blocages exacts de la libération positive

1. Configuration et parents sont des entrées de confiance. Aucun constructeur/
   parseur attesté ne couvre toutes les directives, inclusions, plugins, scripts,
   daemonisation, UID, management, endpoints, routes et TLS. Les certificats/clés
   référencés ne sont pas épinglés par le memfd de configuration.
2. Ouvrir un inode n'authentifie pas les octets d'une image modifiable en place.
   Le banc vérifie l'empreinte externe auparavant ; vérification Python et
   ouverture Rust ne sont pas atomiques. Compte et chemins LAB sont de confiance.
3. Aucun certificat client attesté n'est lié à un principal, organisation, hub
   et grants OpenVPN signés, avec ancre indépendante anti-rollback et révocation
   opérationnelle. Une empreinte management ne suffit pas ;
   `client_auth::Authority` demeure refus uniquement.
4. Réservation atomique des ressources, ACL/routes/DNS effectifs, surveillance
   continue et réconciliation après crash d'un datapath actif restent absents.

**HOLD reste fermé.** Aucun changement moteur/API ou admission, aucun résultat
ne produit un `Connected` Kermaria.

## Tests et commandes observés le 6 novembre 2026

WSL `Ubuntu-26.04`, Linux x64, `rustc 1.93.1`, `cargo 1.93.1`.
Les premiers tests sur DrvFS échouaient au nouveau contrôle des modes
(exécutables vus en 0777). Une compilation sur `/tmp` a échoué faute d'espace.
Les commandes finales utilisent le tmpfs disponible avec de vrais modes Linux ;
aucune protection de permission n'a été abaissée.

Depuis la racine du worktree, sous WSL :

```sh
export CARGO_HOME=/mnt/c/Users/zhounsah/.cargo
export CARGO_TARGET_DIR=/dev/shm/kvp-openvpn-rust-lab-target
export TMPDIR=/dev/shm
export CARGO_INCREMENTAL=0
export CARGO_PROFILE_DEV_DEBUG=0
export CARGO_PROFILE_TEST_DEBUG=0

cargo test --locked --offline --manifest-path crates/kvp-openvpn/Cargo.toml
cargo test --locked --offline --manifest-path crates/kvp-openvpn/Cargo.toml --all-features
cargo fmt --manifest-path crates/kvp-openvpn/Cargo.toml -- --check
cargo clippy --locked --offline --manifest-path crates/kvp-openvpn/Cargo.toml \
  --all-targets --all-features -- -D warnings

export KVP_OPENVPN_RUST_HELD=LAB_ONLY
export KVP_OPENVPN_BINARY=/tmp/kvp-openvpn-community-lab/source/openvpn-2.7.8/src/openvpn/openvpn
cargo test --locked --offline --manifest-path crates/kvp-openvpn/Cargo.toml \
  --all-features --test linux_rust_held -- --ignored --nocapture --test-threads=1
```

Suite sans feature : **20 tests réussis, 5 opt-in ignorés**.
Suite avec toutes les features : **34 tests ordinaires réussis, 6 opt-in ignorés**.
Les 14 tests de supervision utilisent un faux backend sur de vrais processus/
sockets Unix. Les huit nouveaux couvrent refus de FIFO avant lancement, requêtes répétées, seals réellement
refusés en écriture/troncature, CONNECTED inattendu/état doublonné, octets lents,
flux continu, HOLD absent/mal formé, échéance non renouvelable, socket remplacée
et exec d'une autre image **au même PID**. Ce sont des mécanismes OS natifs
sur backend fictif, sans tunnel. La suite conserve aussi les huit groupes de
fixtures Python du banc TUN historique.

Le nouvel essai natif opt-in réussit dans trois modes : **deux vrais lancements
OpenVPN par mode**, observation/arrêt, expiration, mort forcée du backend.
Chaque mode crée trois namespaces neufs, sans veth, NAT, bridge, lien hôte ou
route. Les configurations TLS 1.3/TUN du banc historique sont utilisées en HOLD.
Python prépare namespaces, feuilles auto-signées éphémères sur tmpfs et
baselines, puis appelle Rust ; il n'ouvre aucun management et n'envoie aucune
commande OpenVPN. Matériel supprimé et baselines hôte/namespaces vérifiées.

```text
mode=observe LAB_ONLY rust_supervisor=true backends=2 held=true rollback_verified=true material_removed=true hold_released=false
mode=deadline LAB_ONLY rust_supervisor=true backends=2 held=true rollback_verified=true material_removed=true hold_released=false
mode=backend-exit LAB_ONLY rust_supervisor=true backends=2 held=true rollback_verified=true material_removed=true hold_released=false
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out
```

Une mise au point exigeait initialement INITIAL ; le vrai backend déclare
CONNECTING avant libération de HOLD. CONNECTING est maintenant accepté comme
observation locale ; CONNECTED reste un refus testé.

**Acquis nativement : lancement par Rust, provenance locale, version/state,
absence observée de datapath, arrêt et restauration. Non acquis : libération
HOLD par Rust, TLS/TUN/ICMP via Rust, admission/PKI/Connected Kermaria.**
Le banc [TUN/ICMP positif historique](NATIVE_TUN_LAB.md) utilise toujours son
contrôleur Python ; il ne qualifie pas un datapath activé par ce nouveau code.

## Références et licences

- [Notes management officielles OpenVPN 2.7.8](https://github.com/OpenVPN/openvpn/blob/v2.7.8/doc/management-notes.txt).
- [memfd_create](https://man7.org/linux/man-pages/man2/memfd_create.2.html) et
  [PR_SET_PDEATHSIG](https://man7.org/linux/man-pages/man2/PR_SET_PDEATHSIG.2const.html), Linux man-pages.
- OpenVPN reste un exécutable GPLv2 externe déjà qualifié. Aucun code/binaire
  OpenVPN, certificat, clé ou dépendance cryptographique nouvelle incorporé.

Aucune VM, ressource HOME.BZH ou permission système modifiée ; aucun refus
d'exécution contourné. Phase 10E suspendue.
