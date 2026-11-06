# WireGuard et autorité moteur — bilan local du 6 novembre 2026

## Décision et provenance

**Premier provider productif non acquis. Admission WireGuard toujours fermée,
plan public 503 conservé, aucun nouvel état `Connected`.** Deux écarts de code
sont traités : l'observation de la liaison signée WireGuard depuis une session
mTLS réellement admise par le moteur, puis la revalidation de l'autorité à la
sortie d'une opération du bail WireGuard.

Pilote autoritaire vérifié propre avant création du worktree :
`C:\Users\zhounsah\AppData\Local\KermariaVPN\BuildRuns\p10-realdata-trial-01\source`,
branche `lab/p10-realdata-trial-01`, HEAD
`81ac6bc3b2fb8790a817fd5009eaa19f35c79133`.
La mission `CODEX_NUIT_12_5_12_7_20261106.md`, `AGENTS.md` et l'intégralité de
`docs/SPRINT12_5_12_7_RESULTATS.md` ont été lues ; le backlog et l'état courant
ont été consultés. Les bases anciennes du document nocturne ne remplacent pas
ce HEAD vérifié.

Worktree distinct :
`C:\Users\zhounsah\AppData\Local\KermariaVPN\BuildRuns\wg-engine-admission-20261106\source`,
branche `codex/wg-engine-admission-20261106`.
Écriture limitée à `crates/kvp-server/**` et `crates/kvp-wireguard/**`.
Les documents globaux `docs/ETAT_IMPLEMENTATION.md`,
`docs/SPRINT12_5_12_7_RESULTATS.md` et `backlog/LOTS_CODEX.md` ne sont pas modifiés :
la restriction exclusive de cette reprise impose un bilan dans les crates.
Le responsable du pilote pourra intégrer ces résultats avec les commits.

Au contrôle de livraison, le pilote est toujours propre mais a avancé
indépendamment au HEAD `f0e359f8577ba6a49d47a65b90498c74bd00e2d0` : commits
`a1579b9`, `a8322b5` et `f0e359f`, tous limités aux répertoires Windows SSTP/RRAS.
La liste de fichiers de cette avance ne chevauche aucun fichier de ce chantier.
La base commune vérifiée reste `81ac6bc3b2fb8790a817fd5009eaa19f35c79133`.
Aucun rebase, cherry-pick ni autre intégration n'a été effectué dans le pilote ;
les résultats ci-dessous qualifient le worktree isolé, pas ce nouveau HEAD pilote.

## Chemins étudiés et frontière bloquante

| Source réelle du code | Garantie disponible | Ce qu'elle ne prouve pas |
| --- | --- | --- |
| `kvp-wireguard/src/linux_lab_adapter.rs` | Deux clés `wg` en memfd, trois namespaces anonymes neufs, noyau WireGuard, topologie privée fixe, observations handshake/compteurs/ICMP et retrait sous identité des ressources | Les deux clés privées sont détenues par le contrôleur LAB ; ce banc ne démontre pas qu'un principal distant mTLS détient la clé de son grant |
| `kvp-wireguard/src/linux_policy_lab.rs` | Correspondance exacte des clés générées, grants signés, certificats référencés, routes `/32`, registre local tenu pendant le cycle | Aucun enrôlement mTLS du détenteur de clé ; l'ancre globale et l'émetteur des essais historiques restent des fixtures |
| `kvp-server/src/provider_authority.rs` | Document Ed25519 appliqué, journal courant, ports/fabric, empreinte TLS, génération, admission et worker observés sous verrou moteur | L'inventaire configuré n'est pas exhaustif au niveau OS, inter-providers ou multi-organisations ; il ne fournit pas de réservation globale |
| `kvp-server/src/machine_owner_lab.rs` | Propriétaire LAB de tuple interface dummy/route/fichier résolveur dans namespaces privés, avec journal et quarantaine | Ce propriétaire n'est pas un propriétaire global de pairs WireGuard et n'applique pas leurs ACL |
| `kvp-wireguard/src/admission.rs` | Bail court, sélection signée exacte et relectures d'une autorité externe obligatoire | Aucune implémentation productive d'`AdmissionAuthority`, de preuve native liée à la session ou d'ancre globale n'est disponible |

La seule présence d'un handshake, même récent, ne remplit pas ces contrats.
Un registre local sous ancre double ne peut pas être installé comme autorité
positive. Aucune primitive cryptographique nouvelle, faux registre positif ou
déverrouillage du refus générique de `kvp-policy` n'a été introduit.

## Code livré côté moteur

`Server::wireguard_binding_monitor` donne un moniteur **de consultation Rust**.
Aucun endpoint HTTP, format API/Web, provider installé ou inventaire de
disponibilité n'est modifié. Le constructeur exige le jeton de contrôle réel.
Chaque observation vérifie sous le verrou moteur :

- organisation, hub/port et génération exacte, non une identité déclarée dans
  la requête ; le certificat est celui que le transport mTLS a enregistré ;
- présence de la session admise, identité du worker et du fabric, port activé ;
- identité des octets de politique/signature appliqués et du journal de
  révisions courant, y compris après l'inventaire ;
- grant WireGuard L3 exact : certificat, organisation, hub/port, provider, clé
  publique canonique, routes avec next-hop, DNS, révision et expiration ;
- absence de rotation du jeton de contrôle depuis la création du moniteur ;
- échéance murale et monotone, au plus 30 secondes et sans renouvellement.

La fraîcheur de chaque observation est bornée par l'inventaire moteur
(cinq secondes au plus) et l'expiration du moniteur. L'objet rendu reste un
fait historique non sérialisable, jamais une réservation ou un permis.
Après une erreur, le même moniteur reste invalidé même si la source revient.
Un `Weak` évite qu'un observateur conserve le moteur et ses verrous de fichiers
en vie lors du redémarrage. Le code ne détient aucune ressource OS à nettoyer.

Le moniteur consulte les grants déjà vérifiés ; il ne remplace pas le
vérificateur d'admission par un matcher permissif. Il n'implémente ni
`AdmissionAuthority` ni `WireGuardKeyRegistry` et ne délivre aucun
`AuthorityEvidence` ou `OperationAuthorization`. La validité de la chaîne TLS
au handshake initial et la révocation signée locale restent celles du moteur
existant : aucune preuve de challenge TLS renouvelé, CRL/OCSP externe en continu
ou résistance à une restauration coordonnée n'est ajoutée.

## Code livré côté WireGuard

`AdmissionLease::with_authorization` relit maintenant le binding signé, le
registre et l'autorité **après le callback**. Un changement de session, epoch,
registre, possession, révocation ou échéance survenu pendant le callback fait
échouer le résultat et ferme le bail. Un raccourcissement de l'échéance est
conservé ; une autorité revenue à son état précédent ne rouvre pas le bail.

La détection d'une perte ne retire pas les effets natifs déjà réalisés.
Le compositeur doit encore imposer le fencing, conserver son propriétaire et
prouver le démontage ; un polling ou le Drop de ce bail n'est pas une révocation
du datapath. Voir [le contrat d'admission actualisé](../kvp-wireguard/ADMISSION.md).

```mermaid
flowchart LR
    T[Session QUIC mTLS réellement admise] --> M[Verrou et état moteur]
    P[Politique Ed25519 et journal courant] --> M
    M --> O[Observation exacte certificat / génération / clé / grant]
    O -.-> G[Autorité globale de clés et ressources : absente]
    G -.-> V[Preuve native de possession liée à la session : absente]
    V -.-> D[Admission et datapath WireGuard produit : fermés]
    L[Bail WG à autorité externe] --> R[Relecture avant et après callback]
```

## Vérifications de cette passe

Commits de code, dans l'ordre :

- `e34d1d9dc43bbdffedb980bd020a8fd7d6e41814` — revalidation WireGuard après
  opération, deux régressions et contrat d'admission actualisé ;
- `ae50ab5978443d7db96dd969452ba7524e84e83d` — moniteur de binding moteur
  et extension du banc HTTP/QUIC/mTLS existant. C'est le HEAD de code testé ;
  le rapport est livré dans un commit documentaire ultérieur sur la même branche.

| Vérification | Résultat observé | Nature de la preuve |
| --- | --- | --- |
| `cargo test -p kvp-server --locked --offline` | **Code 0, 38 tests réussis**, zéro échec/ignoré : 18 bibliothèque + 2 double endpoint + 2 approbation + 1 promotion + 15 processus | Serveur, HTTP et QUIC/mTLS loopback réels, politiques/certificats fixtures ; pas de WireGuard OS. La suite précède l'ultime garde du moniteur contre un saut d'horloge pendant la lecture |
| Relance `cargo test -p kvp-server --lib --locked --offline` après cette dernière garde | **Code 0, 18 tests réussis**, zéro échec/ignoré | Même bibliothèque et banc moteur sur le HEAD de code final `ae50ab5` |
| `cargo fmt -p kvp-server --check` | **Code 0** | Formatage serveur |
| `cargo clippy -p kvp-server --locked --offline --lib -- -D warnings` | **Code 0** | Bibliothèque finale, sans avertissement ; pas de revendication Clippy toutes cibles |
| Suite `kvp-wireguard` hors ligne | **Code 0, 75 tests exécutés réussis + 1 doctest négatif réussi**, cinq opt-in ignorés | 54 unitaires, 14 admission, 6 proof, 1 provider binding ; doubles et fixtures explicitement identifiés |
| Format et Clippy WG `--lib --test admission -- -D warnings` | **Code 0** pour les deux | Bibliothèque et régressions modifiées |
| `git diff --check` | **Code 0** | Vérification des espaces du patch |

Les sorties des cibles de la suite serveur rendent respectivement
`18 passed`, `2 passed`, `2 passed`, `1 passed` et `15 passed`, sans échec.
La suite admission WG rend `14 passed; 0 failed`, et le doctest de durée de vie
rend `1 passed; 0 failed`. Ces sorties sont observées dans ce worktree, sans
les extrapoler à un autre HEAD ou à une qualification Windows.

Le banc moteur utilise HTTP et QUIC/mTLS réels en loopback, une CA et des feuilles
éphémères `rcgen`, une politique signée Ed25519 éphémère et les journaux de
fichiers réels. Le nouveau moniteur ne lit pas l'autorité double du plan.
Les candidats 200 du banc historique restent des résultats du **double de
planification distinct** ; le moniteur ne les consomme jamais.

Les cas ajoutés au banc couvrent les jetons invalides, treize substitutions de
cible, session en attente et génération remplacée par injection explicite,
rotation du jeton, certificat de session altéré, port retiré, journal avancé
avant application de politique, invalidation irréversible et réouverture du
journal après arrêt du moteur. Les altérations d'état sont des injections de
défauts ; elles ne sont pas présentées comme des événements réseau natifs.

Les deux régressions nouvelles de `tests/admission.rs` emploient explicitement
une autorité double. Elles testent sept changements pendant le callback et
l'échéance raccourcie en sortie. Aucun test sur double n'est une autorité
positive installée dans le moteur ou le provider.

Chronologie des échecs conservée :

1. Première suite bibliothèque serveur : **17 réussis, 1 échec** lors de la
   réouverture du journal (`Store`). La référence forte du nouveau moniteur
   maintenait le moteur et son verrou en vie ; elle a été remplacée par `Weak`.
2. Invocation suivante : arrêt avant les tests, le répertoire `TMPDIR` sous
   `/dev/shm` avait disparu entre les invocations WSL. Sa recréation explicite
   est ajoutée aux commandes ; aucune cause de disparition n'est affirmée.
3. `rustfmt` n'était pas dans le PATH Windows de cette session ; le formatage
   utilise ensuite `/usr/bin/rustfmt` sous WSL. Aucun outil n'est installé.

## Environnement et reproduction

WSL `Ubuntu-26.04`, Rust/Cargo système 1.93.1 ; cache Cargo Windows préexistant,
résolution `--locked --offline`, aucune dépendance ajoutée ni lockfile modifié.
Le prévol constate la racine WSL pleine, C: avec de l'espace et `/dev/shm`
disponible. La compilation serveur est sur C:, les temporaires des tests sur
tmpfs. La suite WireGuard et son Clippy ont utilisé un target privé sur tmpfs.

```sh
set -e
mkdir -p /dev/shm/kvp-wg-engine-20261106-tmp
export CARGO_HOME=/mnt/c/Users/zhounsah/.cargo
export CARGO_TARGET_DIR=/mnt/c/Users/zhounsah/AppData/Local/KermariaVPN/BuildRuns/wg-engine-admission-20261106/target
export TMPDIR=/dev/shm/kvp-wg-engine-20261106-tmp
export CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0
export CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=2
cd /mnt/c/Users/zhounsah/AppData/Local/KermariaVPN/BuildRuns/wg-engine-admission-20261106/source
cargo test -p kvp-server --locked --offline
cargo fmt -p kvp-server --check
cargo clippy -p kvp-server --locked --offline --lib -- -D warnings
export CARGO_TARGET_DIR=/dev/shm/kvp-wg-engine-20261106-target
cargo test --manifest-path crates/kvp-wireguard/Cargo.toml --locked --offline
cargo fmt --manifest-path crates/kvp-wireguard/Cargo.toml --check
cargo clippy --manifest-path crates/kvp-wireguard/Cargo.toml --locked --offline --lib --test admission -- -D warnings
```

Aucune nouvelle campagne native WireGuard n'est lancée : les cinq essais opt-in
restent ignorés et les handshakes/ICMP historiques ne sont pas attribués à ce
chantier. La lecture de baseline WSL initiale voit `lo` et `eth0`, sans
`dummy0` ; cela n'explique ni sa provenance ni sa disparition historiques.
Aucune interface ou route hôte n'a été nettoyée et aucun nouveau namespace de
recette WireGuard n'a été créé. Aucun accès VM, mutation HOME.BZH, paramètre
global d'hyperviseur, chantier Windows/SSTP/IKEv2 ou phase 10E. Aucun refus n'a
été contourné.

## Étape nécessaire pour le premier provider productif

Il reste à fournir et qualifier une autorité indépendante de révision/révocation
et une réservation atomique des clés et ressources entre tous les propriétaires,
puis une preuve native fraîche de possession WG liée au certificat et à la
génération mTLS du **détenteur distant**. Le même propriétaire devra appliquer
les interfaces/routes/ACL, surveiller l'autorité et le trafic bidirectionnel,
fencer à la révocation/expiration et vérifier son nettoyage, avec récupération
après crash. Le moniteur livré peut fournir la consultation exacte du moteur
pour cette composition ; il ne satisfait pas ces autres prérequis.
