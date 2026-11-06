# Sprint 12.7 — baseline natif HOLD et arrêt conservateur

Base autoritaire vérifiée : `932b2ded9a1873d5d2ded2206348d8b3e5b80a6c`,
branche pilote `lab/p10-realdata-trial-01`, propre à la lecture initiale.
Branche de livraison : `codex/s12-7-engine-openvpn-owner-20261106`.
Worktree :
`C:\Users\zhounsah\AppData\Local\KermariaVPN\BuildRuns\s12-7-engine-openvpn-owner-20261106\source`.
Toutes les écritures suivies de ce chantier sont sous `crates/kvp-server/**`.
Commit code et banc : `e64784533523d289af76364632f19858a18f5296`.

À la vérification finale, le pilote a avancé parallèlement à
`ec80ce798c33775e5ad40ff68e25603d7a91b497`, arbre propre : `6f6ba31`
(supervision API/Web) puis `ec80ce7` (preuves et limites). Le diff depuis la
base touche uniquement `server/control-api/**` et `server/web/**`, sans
chevauchement avec cette remise. Le merge-base reste `932b2de`. Aucune
intégration au pilote ni qualification de la combinaison API/Web + ce lot
moteur n'a été effectuée par ce chantier.

## Décision et écart fermé

Le chemin OpenVPN Community réel existant reste **HOLD uniquement**. Aucune
autorité de propriété OS globale, réservation exclusive de TUN, admission
OpenVPN liée à une autorité indépendante ou récupération après crash n'a été
trouvée dans le chemin installé. `PlanningAuthority::snapshot()` reste `None`,
le plan conserve son refus 503 et `activation` reste `unavailable`. Aucun état
`Connected`, tunnel ni trafic produit n'est acquis par cet incrément.

L'inspection a identifié deux écarts dans l'adaptateur natif privé :

- `NativeHeld::stop()` vérifiait la récolte du processus mais pas le retour de
  l'inventaire réseau au baseline. Le runner externe comparait le réseau ;
  cette comparaison ne protégeait pas la décision du moteur lui-même.
- `stop()` retirait le backend de l'objet avant de connaître le résultat. Un
  deuxième appel pouvait donc rendre `Ok(())` après un premier échec.

L'adaptateur conserve désormais les handles réseau/montage du thread exécutant
(`/proc/thread-self`, pas seulement le thread principal) et refuse une
portée identique à PID 1 pour chacun des deux namespaces. Il collecte liens,
adresses, routes de toutes les tables IPv4/IPv6, règles des deux familles et
identité/contenu haché du résolveur. La collecte exige un seul lien `lo` au
prévol. Elle est comparée avant/après chaque observation et avant/après
l'arrêt, y compris après un précédent arrêt. Chaque série de six commandes
`ip` partage une échéance monotone de deux secondes ; chaque réponse est
bornée à 64 Kio, le fichier résolveur régulier à 4 Kio. Les sondes sont
récoltées aussi en cas d'échec. Aucun inventaire brut ni contenu DNS ne sort
dans les événements.

Une erreur d'observation, de baseline, de récolte ou de nettoyage rend
l'incertitude persistante dans cet objet. Le retrait de l'enfant possédé est
toujours tenté, même si le baseline diverge. Le moteur reçoit un échec de
`stop()` et conserve `quarantine` / `cleanup_unconfirmed`. L'adaptateur ne
retire jamais une route, règle, adresse ou configuration DNS étrangère pour
fabriquer un retour au baseline. Le retour ultérieur du réseau à son état
initial ne blanchit pas le précédent échec.

Le contrôleur moteur vérifie également une demande d'arrêt avant la fabrique
native. L'autorisation et l'intention durable précèdent ce callback ; la
dernière revalidation de l'autorité le suit. L'annulation conserve donc la
barrière de réattribution existante mais ne crée aucun processus.

```mermaid
flowchart LR
    P[Politique Ed25519 appliquée et journal] --> E[Moteur et session QUIC mTLS]
    E --> R[ProviderRuntime : autorisation et intention durable]
    R --> H[NativeHeld : Community réel maintenu en HOLD]
    B[Baseline du namespace privé] --> H
    H --> S[Arrêt ciblé de notre enfant]
    S --> V{Baseline et récolte confirmés ?}
    V -->|oui, aucun échec antérieur| T[stopped]
    V -->|non ou incertitude antérieure| Q[quarantine]
```

Cette relation concerne le banc HOLD ; elle ne délègue aucune autorité réseau
globale au baseline et ne lie pas une identité OpenVPN authentifiée au moteur.

## Banc et critère natif nouveau

`tests/run_provider_baseline_native.py` crée un namespace réseau et un
namespace de montage neufs pour **chaque** scénario, un tmpfs privé et un
fichier résolveur privé monté avant les tests. Il refuse les namespaces hôte
avant le premier `mount`. Le parent lit son inventaire avant/après chaque
scénario et interrompt la campagne à la première divergence ou erreur.
L'image Community préexistante est copiée dans le tmpfs et comparée au pin
SHA-256 du matériel local précédemment qualifié :
`deab639c7976ae2f929b14fe67f927834b3fd828a74cf7aeba701bc94ca35a45`.
Ce réemploi ne constitue pas une nouvelle attestation de provenance indépendante.

Le nouveau critère est la **détection native de dérive et le refus persistant
de nettoyage**, avec corrélation de la quarantaine au moteur. Il ne répète pas
le banc du propriétaire `dummy` et ne supprime aucun lien du parent, notamment
le `dummy0` de provenance inconnue signalé dans la consigne de reprise.

| Scénario | Objet et preuve exigée |
| --- | --- |
| `lifecycle` | Régression : QUIC mTLS et grant signé fixtures, Community réel HOLD, expiration, révocation signée et récolte ; baselines enfant/parent identiques |
| `engine_drift` | Même chaîne moteur, puis route blackhole étrangère en table 4242 ; enfant récolté, état moteur/HTTP en quarantaine, route conservée dans le seul namespace jetable ; parent identique |
| `route` | Route étrangère détectée à l'observation ; arrêt refusé deux fois, enfant absent, route conservée |
| `rule` | Règle étrangère détectée ; même refus et conservation |
| `address` | Adresse ajoutée sur `lo`, détectée ; même refus et conservation |
| `resolver` | Modification du seul fichier résolveur privé détectée ; contenu étranger conservé |
| `stop_only` | Route étrangère créée sans observation intermédiaire ; `stop()` seul doit détecter la dérive |
| `namespace` | Seul le thread de test passe dans un autre namespace réseau neuf ; observation et arrêt refusés, enfant récolté, refus persistant après retour au namespace privé initial |

Dans les cinq cas `route`, `rule`, `address`, `resolver` et `stop_only`,
**l'injecteur du test** retire ensuite son
propre défaut exact, après vérification de sa conservation par l'adaptateur.
Un troisième `stop()` et une nouvelle observation doivent rester refusés.
Ce retrait par l'injecteur ne prouve pas un nettoyage effectué par le backend.
Dans `engine_drift`, la route reste jusqu'à la disparition du namespace :
`childBaselineUnchanged=false` est attendu et le relevé exige exactement
cette seule différence. La disparition du namespace n'est pas une récupération
durable après crash.

Les certificats, ancre et politiques de test sont des fixtures éphémères.
QUIC, mTLS, signature, HTTP, processus Community, management, objets réseau
injectés et récolte sont réels dans les tests natifs. Le test ordinaire
`mtls_policy_and_lifecycle_with_explicit_backend_double` utilise explicitement
un faux backend ; son succès n'est jamais une preuve de tunnel ou de trafic.

## Vérification et résultats

Les preuves définitives sont [le relevé natif de la première campagne](
evidence/engine-baseline-20261106/native-attempt01.json) et
[les vérifications et empreintes des sources](evidence/engine-baseline-20261106/checks.json).
Les commandes utilisent WSL Ubuntu 26.04 et Cargo/Rust Linux 1.93.1 ; aucun
build ni essai natif Windows n'est revendiqué. Ce relevé local ne constitue
pas une attestation cryptographique indépendante.

La suite serveur complète a réussi : **38 tests** (18 bibliothèque, 2 double
écoute, 2 approbation, 1 promotion et 15 processus), aucun échec ni ignoré.

| Vérification de cette branche | Code et résultat | Portée |
| --- | --- | --- |
| `cargo test --locked --offline -p kvp-server` | 0 ; 38 réussis | Moteur, politique/journaux, transports et refus de plan ; aucune activation OpenVPN |
| Tests ordinaires du sous-projet natif | 0 ; 1 réussi, 3 opt-in ignorés | QUIC mTLS/HTTP/signature réels et backend double explicitement nommé |
| Nouveau runner natif, première campagne | 0 ; 8 scénarios réussis | Community réel HOLD et défauts OS réels dans 8 namespaces neufs |
| Clippy serveur `--lib -- -D warnings` | 0 | Bibliothèque serveur modifiée |
| Clippy sous-projet natif `--all-targets -- -D warnings` | 0 | Adaptateur, baseline et tests |
| Deux `cargo fmt --check`, syntaxe Python, `git diff --check` | 0 pour chaque contrôle | Vérifications statiques |

La preuve native porte `passed=true`, `parentBaselineUnchanged=true` et huit
codes de scénario 0. Le cas `engine_drift` conserve exactement sa route
étrangère, porte `foreignRouteRetained=true` et termine par
`quarantine/cleanup_unconfirmed` ; son baseline enfant diffère volontairement.
Le cycle normal termine par `stopped/lease_expired` puis
`stopped/authority_lost`. Tous les scénarios gardent `activation=unavailable`,
`tunnel=not_exercised`, `traffic=not_exercised`.

Empreintes des binaires effectivement exécutés :

- `lifecycle` : `23c48e3638421220fd1584d9609e1ac58e2d09cc3bdfb6530c0dd49fa175648e` ;
- `baseline` : `47eef9decb9c5e5372a1f8fe7b9e51a43cd60a732ec7c4a9a911a3a485e3caaa`.

Quelques premières commandes WSL ont placé leurs artefacts Cargo ignorés sous
`C:\Users\zhounsah\Documents\Dev\Kermaria VPN\crates\kvp-server\target\owner-wsl`.
Les chemins de compilation montrent bien les sources de ce worktree distinct.
La construction finale, le banc natif et les derniers contrôles statiques
utilisent un chemin d'artefacts absolu sous le worktree de livraison. Aucun
fichier suivi de l'autre arbre n'a été édité ; aucun nettoyage global n'a été
effectué.

```sh
export CARGO_HOME=/mnt/c/Users/zhounsah/.cargo
export CARGO_TARGET_DIR="$PWD/crates/kvp-server/target/owner-wsl"
export TMPDIR="$CARGO_TARGET_DIR/tmp"
export CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0
mkdir -p "$TMPDIR"
cargo test --locked --offline -p kvp-server
cargo clippy --locked --offline -p kvp-server --lib -- -D warnings
cargo test --locked --offline --manifest-path crates/kvp-server/native-runtime-lab/Cargo.toml
cargo clippy --locked --offline --manifest-path crates/kvp-server/native-runtime-lab/Cargo.toml --all-targets -- -D warnings
cargo fmt -p kvp-server --check
cargo fmt --manifest-path crates/kvp-server/native-runtime-lab/Cargo.toml --check
```

Le runner natif exige root et `KVPN_SERVER_NATIVE_HOLD=LAB_ONLY`, un chemin
absolu explicite vers l'image, son pin et les deux binaires d'intégration issus
du dernier build (`--lifecycle-binary` et `--baseline-binary`). Les noms exacts
proviennent de la sortie Cargo ; les empreintes figurent dans la preuve.

```sh
KVPN_SERVER_NATIVE_HOLD=LAB_ONLY python3 crates/kvp-server/tests/run_provider_baseline_native.py \
  --image /chemin/absolu/du/materiel/qualifie/openvpn \
  --sha256 deab639c7976ae2f929b14fe67f927834b3fd828a74cf7aeba701bc94ca35a45 \
  --lifecycle-binary "$CARGO_TARGET_DIR/debug/deps/lifecycle-4c8e940f5855ae4c" \
  --baseline-binary "$CARGO_TARGET_DIR/debug/deps/baseline-b9410cc02930ca6d" \
  --output crates/kvp-server/evidence/engine-baseline-20261106/nouvelle-campagne.json
```

## Limites conservées et remise

La comparaison porte sur des lectures successives : elle n'est pas un
instantané noyau atomique, ne détecte pas une modification/restauration entre
collectes et ne résiste pas à root hostile. Les deadlines des sondes ne
suppriment pas les limites d'ordonnancement ou de blocage noyau ; les appels
management et arrêt gardent les budgets du superviseur préexistant. Le fichier
résolveur observé ne prouve aucune résolution DNS ou configuration NRPT.
L'incertitude persistante est en mémoire dans l'adaptateur ; le moteur conserve
sa barrière durable de tentative unique, sans nouvelle récupération automatique.

Le baseline ne réserve ni ressource réseau ni TUN, ne remplace pas un owner
exclusif et ne produit aucun `ResourceSnapshot`. La voie positive complète
reste impossible dans les autorités installées observées. Aucun fallback sur
double, aucune libération HOLD et aucune fiction `Connected` n'ont été ajoutés.

Aucune VM DEV n'a été utilisée : aucune étape identité/isolation/BitLocker/
checkpoint/rollback VM n'est prétendue validée. Production HOME.BZH,
hyperviseurs, NDIS et 10E sont hors de cette campagne. Aucun refus plateforme
n'est contourné. `server/control-api`, `web/admin`, les autres crates et le
pilote n'ont pas été édités. Les mises à jour du backlog et de
`docs/ETAT_IMPLEMENTATION.md` restent à intégrer par le responsable du pilote,
car leur écriture dépasserait le périmètre exclusif demandé.
