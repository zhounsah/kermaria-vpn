# Cycle provider sous autorité moteur — LAB_ONLY, 6 novembre 2026

> Incrément depuis le pilote `932b2de` : [baseline natif et refus persistant de
> nettoyage](SPRINT12_7_ENGINE_RESULTATS_20261106.md). Le contrôleur tient compte
> d'un arrêt demandé avant la fabrique ; l'adaptateur compare le namespace privé
> avant/après observation et arrêt. Une incertitude reste en quarantaine, même
> après restauration du baseline par le banc. HOLD et plan 503 restent fermés.

Base : `b977b3ef0042045e9159803106b246eedfe101a8`, branche
`codex/s12-server-provider-runtime`. Ce lot ne modifie ni le pilote ni
`kvp-openvpn`, `kvp-policy` ou le verrou Cargo racine. Le responsable du pilote
intègre séparément le backlog et l'état global. Les preuves sont conservées
localement dans cette branche distincte.

Le cycle réellement implémenté compose l'autorité moteur Kermaria et le
backend natif OpenVPN existant **en HOLD uniquement**. Le plan reste 503,
`activation` reste `unavailable` et aucun `Connected` provider n'est publié.
Cette tranche ne libère pas HOLD et ne crée ni TUN, route, DNS ou trafic VPN.
La cible de production reste Windows Server 2025 ; Linux sert ici de banc.

## Autorité et cycle

`Server::provider_runtime()` fournit un contrôleur opt-in. Son appel
`supervise_held` (identifiant Rust : `supervise_held`) est synchrone ; l'appelant
l'exécute sur un thread dédié, conserve ce thread pendant toute la vie du
backend et attend sa terminaison avant d'arrêter le moteur. Il ne faut jamais
l'exécuter sous le verrou moteur. Aucune route HTTP de lancement ni shell
administratif n'est ajoutée.

Avant la fabrique native, puis avant et après chaque observation, le contrôleur
exige le document/signature réellement appliqués, le journal de révision
courant, le grant exact OpenVPN L3, le certificat de la session mTLS QUIC,
sa génération précise, son admission, son canal vivant, son handle de fermeture
et son port réel activé. Les routes et DNS du grant sont des permissions ;
ils ne deviennent pas des objets OS possédés. Une politique ou génération
nouvelle ne renouvelle pas l'ancien cycle : celui-ci est arrêté.

L'intention `provider.hold` est synchronisée dans le journal de contrôle avant
la fabrique. Le jeton de contrôle est vérifié en temps constant. Une seule
tentative par identifiant provider est permise, y compris avec une autre clé
d'idempotence et après réouverture du journal. Cette barrière conservatrice
reste après un arrêt propre : aucune récupération native indépendante après
crash n'est encore livrée et aucun effacement automatique ne la contourne.
Un échec de lancement est traité comme un nettoyage non confirmé.

Le budget monotone est borné à 30 secondes, la boucle attend au plus 50 ms
entre observations et revalide après tout appel backend. La durée maximale
d'un appel natif reste celle de l'adaptateur : lancement 2 secondes, canal
management avec échéance absolue de 5 secondes. Une perte d'autorité conduit
à `stopping`, puis `stopped` seulement après arrêt confirmé ; un retrait
incertain ou un unwind conduit à `quarantine`. Ces états décrivent ce cycle
HOLD, jamais une connexion VPN. Le journal existant garde ses limites connues
d'ancrage indépendant et de protection contre un rollback global de machine.

## Adaptateur réel et isolation Cargo

`native-runtime-lab/Cargo.toml` possède son propre `[workspace]` et son propre
`Cargo.lock`. Ses dépendances par chemins utilisent `kvp-server` et le vrai
`kvp-openvpn::supervisor::HeldBackend` ; aucun backend n'est recopié ni inclus
textuellement. La bibliothèque native expose `NativeHeld` et `HoldIdentity`.

L'adaptateur exige l'opt-in `KVPN_SERVER_NATIVE_HOLD=LAB_ONLY`, root dans un
namespace réseau distinct de PID 1, uniquement `lo` et un stockage privé 0700
sur tmpfs. Il copie l'image fournie dans ce stockage et vérifie SHA-256 avant
le premier exec. La configuration est fixe : client TLS 1.3, `dev null`,
aucun script, compression refusée, destinataire loopback inerte, HOLD jamais
libéré. Le certificat et la clé PKCS#8 de banc sont fournis explicitement par
`HoldIdentity` et restent dans les fichiers privés et memfd du superviseur.
Leur présence satisfait le prévol des options OpenVPN ; elle ne constitue pas
une authentification OpenVPN. L'identité Kermaria observée dans cette tranche
est la session QUIC mTLS du moteur. Le backend existant vérifie enfant direct,
image/namespace, SO_PEERCRED du canal management, état HOLD et absence de
TUN/socket IP dans son inventaire natif. L'arrêt récolte l'enfant et retire
ses objets privés ; le PID doit ensuite être absent de `/proc`.

Les diagnostics natifs d'échec ne publient que `stage` statique et `ErrorKind`.
Les événements de cycle ne contiennent ni jeton, clé, DER, route, DNS ou profil.

## Status corrélé

Le schéma de `/internal/v1/provider-authority` version 1 reste inchangé.
Le nouvel endpoint de lecture `/internal/v1/provider-runtime?organization=…`
exige le jeton de contrôle et la bonne organisation, avec `Cache-Control:
no-store`. Il conserve `activation: unavailable` et `fallback: false`.

L'enveloppe comporte `version`, `mode`, `organization`, `source`, `scope`,
`activation`, `fallback`, `capturedAt`, `runs`. Le scope vaut
`provider_held_lifecycle`. Chaque observation comporte exactement :
`providerId`, `hubId`, `portId`, `generation`, `policyRevision`, `policySha256`,
`correlationId`, `phase`, `observedAt`, `stopReason`, `backendPid`, `activation`.
Les phases sont `preparing`, `held`, `stopping`, `stopped`, `quarantine` ; les
raisons sont `requested`, `lease_expired`, `authority_lost`, `backend_failed`,
`cleanup_unconfirmed`, `interrupted` ou null. Le PID est null en phase finale.
`observedAt` date l'observation historique : le GET ne sonde pas le backend et
ne prolonge aucun droit. Une liste vide signifie aucun cycle observé dans cette
instance ; aucun cycle fictif n'est ajouté pour les grants configurés.

## Recette et preuves

Le banc `native-runtime-lab/tests/lifecycle.rs` établit une vraie session QUIC
mTLS en loopback, une politique fixture signée Ed25519 et un journal réel. Son
test ordinaire utilise un double backend explicitement nommé : refus avant
fabrique pour mauvais jeton/génération/digest/révision/routes/provider/budget,
expiration, arrêt demandé, panne d'observation, nettoyage incertain, échec de
lancement, panic, status authentifié et révocation signée. Ce test ne prouve
aucun OpenVPN natif. Le test opt-in remplace ce double par le backend réel et
observe HOLD/status/révocation/récolte.

Le runner `tests/run_provider_runtime_native.py` crée uniquement des namespaces
réseau et montage privés, sans namespace PID. Il monte un tmpfs neuf sur `/tmp`
dans ce namespace et active uniquement `lo`. L'image DrvFS est copiée en tmpfs,
vérifiée puis passée en 0500 avant l'adaptateur. Les interfaces/adresses,
routes IPv4/IPv6 de toutes tables, règles et hash/identité du résolveur sont
comparés avant et après dans le namespace et sur le parent. Une divergence
échoue sans nettoyage arbitraire. Les clés restent dans le tmpfs privé.

Les premiers essais natifs ont échoué avant HOLD : la première configuration
omettait le certificat et la clé exigés par les options du client OpenVPN.
Le contrôleur a conservé `quarantine` ; les baselines ont été retrouvés égaux.
La correction passe explicitement le matériel fixture du banc dans
`HoldIdentity`. Le deuxième essai a ensuite été refusé à `private_storage` :
le dossier temporaire hérité de l'umask 022 n'était pas privé 0700. Le runner
applique désormais `os.umask(0o077)` dans son enfant isolé avant le test ;
le contrôle de permissions de l'adaptateur reste inchangé. Les baselines
parent et enfant sont restés identiques lors de ces refus. Les échecs ne
sont pas présentés comme des connexions.

La preuve `evidence/provider-runtime-20261106/native-final.json` établit un
PASS natif du cycle HOLD : `testExitCode=0`, `namespaceExitCode=0`,
`nativeTestPassed=true`, `childBaselineUnchanged=true`,
`parentBaselineUnchanged=true`, aucun diagnostic de refus. Les deux cycles
atteignent `held`, puis `stopping` et `stopped` : échéance du bail puis retrait
sur révocation signée. Image OpenVPN :
`deab639c7976ae2f929b14fe67f927834b3fd828a74cf7aeba701bc94ca35a45` ;
binaire de test natif effectivement exécuté :
`e10f8ec3371cd98b15610e7ebb6d56d7605d9dabb3e65ab22f994fa3e934de1f`.
Les tentatives échouées sont conservées dans `native-attempt01.json` et
`native-attempt02.json`. Le résultat confirme HOLD/processus/management,
expiration/révocation et récolte ; tunnel et trafic restent explicitement
`not_exercised`, activation `unavailable`.

La suite serveur complète `cargo test --locked --offline -p kvp-server` a
réussi : **38 tests**, dont 18 bibliothèque et 20 intégration (2 double écoute,
2 approbation, 1 promotion, 15 processus). Clippy strict de la bibliothèque
serveur et Clippy strict de toutes les cibles du sous-projet natif sont PASS.
Les deux commandes de format sont PASS. Aucun verrou racine ni source
`kvp-openvpn` ou `kvp-policy` n'est modifié.

Commandes depuis le worktree sous WSL, avec `CARGO_HOME=/mnt/c/Users/zhounsah/.cargo`,
`CARGO_TARGET_DIR=$PWD/crates/kvp-server/target/runtime-wsl`,
`TMPDIR=$CARGO_TARGET_DIR/tmp`, `CARGO_PROFILE_DEV_DEBUG=0`, `CARGO_INCREMENTAL=0` :

```sh
cargo test --locked --offline -p kvp-server
cargo clippy --locked --offline -p kvp-server --lib -- -D warnings
cargo test --locked --offline --manifest-path crates/kvp-server/native-runtime-lab/Cargo.toml
cargo clippy --locked --offline --manifest-path crates/kvp-server/native-runtime-lab/Cargo.toml --all-targets -- -D warnings
cargo fmt -p kvp-server --check
cargo fmt --manifest-path crates/kvp-server/native-runtime-lab/Cargo.toml --check
python3 crates/kvp-server/tests/run_provider_runtime_native.py --image "$PWD/crates/kvp-server/target/provider-openvpn/source/openvpn-2.7.8/src/openvpn/openvpn" --sha256 deab639c7976ae2f929b14fe67f927834b3fd828a74cf7aeba701bc94ca35a45 --test-binary "$PWD/crates/kvp-server/target/runtime-wsl/debug/deps/lifecycle-0fcbdea705ee4c0e"
```

Le nom exact du binaire de test est à reprendre de la sortie Cargo après toute
modification de dépendances ; son hash figure dans la preuve native finale.
La compilation du Community officiel relève de
`tests/build_openvpn_isolated.py`, maintenu séparément par le responsable.

## Activation produit encore absente

Manquent : inventaire et réservation atomiques OS globaux, récupération native
après crash, autorité de certificat/révocation indépendante au-delà du banc,
liaison d'une session OpenVPN à cette autorité, libération HOLD sous cette
autorité, tunnel natif et trafic sous ACL/routes/DNS produit, puis teardown
complet corrélé. Le propriétaire Linux `NamespaceOwner` existant possède son
tuple dummy dans son autre banc ; il n'est pas détourné en autorité globale
pour OpenVPN. WireGuard reste refusé par le validateur existant. Les
protections Windows, HOME.BZH, les hyperviseurs et la phase 10E restent hors
périmètre.
