# Sprint 12.7 — propriétaire global du namespace LAB, admission encore fermée

6 novembre 2026. Base autoritaire vérifiée propre :
`2fba93e59354c6c5fd9780ab05c9bbee2b5f74a6`, branche
`lab/p10-realdata-trial-01`. Développement exclusivement dans
`codex/s12-7-first-provider-20261106`, worktree
`C:\Users\zhounsah\AppData\Local\KermariaVPN\BuildRuns\s12-7-first-provider-20261106\source`.
Le pilote n'est ni édité, ni fusionné, ni déployé.

**Décision : progrès fonctionnel et natif sur la propriété de ressources LAB ;
premier provider admis et connexion OpenVPN moteur non acquis.** Le plan public
conserve 503, `activation=unavailable`, `PlanningAuthority::snapshot() == None`.
Aucun `Connected` n'est ajouté. Pas de nouveau tunnel OpenVPN, mTLS OpenVPN,
trafic bidirectionnel ou qualification Windows dans ce lot.

## Ce qui est réellement livré

`global_resource_owner_lab.rs` fournit un propriétaire unique pour **tout son
namespace réseau Linux LAB**, sans choisir un verrou par organisation, provider,
répertoire ou namespace de montage. Une socket Unix abstraite de nom fixe,
détenue durant toute la vie de l'objet, exclut une seconde instance par le noyau.
La recette lance réellement un concurrent dans un autre namespace de montage :
il reçoit `global_owner_busy`. Aucun fichier de verrou remplaçable n'intervient.
Cette autorité ne couvre pas les autres namespaces de la machine ni les anciens
adaptateurs qui n'utilisent pas ce propriétaire. Elle n'est pas installée comme
autorité de planification globale du moteur.

L'ouverture exige `KVPN_GLOBAL_OWNER_LAB=LAB_ONLY`, root, namespaces réseau et
montage distincts de PID 1, aucune propagation de montage partagée/esclave,
uniquement `lo`, aucune route et règles standard. Les descripteurs des namespaces
restent ouverts et leur identité encadre les collectes. L'objet est lié au thread
(`!Send` et `!Sync`) ; les contrôles emploient `/proc/thread-self`.

Après le baseline, une interface témoin `kvpguard0`, type `dummy`, sans adresse
ni route, est créée avec un alias aléatoire. Ce témoin précède tout TUN/route.
Une sortie sans `finish()` ou un crash le conserve dans le namespace. Une
nouvelle instance, même depuis un autre montage, refuse alors de reprendre.
Il n'existe aucune commande de remise à zéro ou récupération automatique.
Le témoin est distinct du `dummy0` historique du parent, qui reste intact.

Les réservations appartiennent au même registre, toutes organisations/providers
participants confondus. Chaque tuple contient organisation, provider, génération
de corrélation, nom TUN et préfixes IPv4 privés canoniques. Une génération fournie
n'authentifie pas son détenteur. Le module n'accorde aucun droit : l'autorisation
par le moteur et une autorité indépendante restent préalables à une future
intégration. Les capacités de réservation sont opaques, non clonables et liées
à l'incarnation du propriétaire ; elles ne sont pas désérialisables depuis HTTP.

Les préfixes qui se chevauchent, doublons de nom, second tuple du même provider
dans une organisation et rejeux de génération déjà consommée dans cette
incarnation sont refusés avant effet. Un tuple contenant une route disjointe et
une route en conflit est refusé en entier, sans créer le second TUN. Le registre
est borné à 64 réservations simultanées et 256 générations consommées. DNS,
IPv6 unicast, route par défaut, préfixes publics et TAP/L2 sont refusés.

Une réservation réussie crée un vrai TUN par `TUNSETIFF`, avec `IFF_TUN_EXCL`,
`IFF_NO_PI`, une seule file et sans persistance. Le FD `CLOEXEC` reste privé au
propriétaire. Le TUN est levé sans génération automatique d'adresse IPv6 ; les
routes exactes sont ajoutées par iproute2 avec protocole 242. Le collecteur vérifie
le TUN, ses préfixes, protocole/scope des routes, absence de passerelle/adresse
source/expiration, absence d'adresse du TUN et absence d'autre effet. La route
multicast IPv6 locale éventuellement générée par le noyau est contrôlée ; elle
ne constitue pas un droit IPv6. Aucun paquet n'est lu ou écrit et aucune adresse
de tunnel n'est configurée. Les noms `openvpn`/`wireguard` du banc sont des labels
de réservation ; ils ne prouvent pas le lancement de ces protocoles.

La réservation du tuple est atomique **dans ce registre sérialisé avant effets**.
Les appels OS successifs ne sont pas une transaction noyau. Une erreur après
réservation met le domaine en quarantaine persistante pour la vie de l'objet,
sans retry ni acquittement de nettoyage. Le témoin interdit une reprise après
sortie. L'absence d'un objet n'est pas déduite d'un échec de commande.

Le retrait normal revalide l'inventaire complet, puis ferme uniquement le FD TUN
possédé. Linux retire ce TUN non persistant et ses routes. Le collecteur exige
que tous les autres tuples et le reste du baseline soient conservés. Il n'y a
ni `route flush` ni suppression de route choisie par simple texte. Une dérive
préalable interdit le retrait normal et conserve la quarantaine. À la sortie
du processus, le noyau ferme néanmoins ses FD ; cette destruction du TUN
ne blanchit pas le résultat de nettoyage incertain.

`finish()` ne retire le témoin qu'après retrait de toutes les réservations et
revalidation complète ; le retour au baseline est encore contrôlé après retrait.
La recette vérifie une réouverture après fin propre. Les générations consommées
ne sont pas un journal durable après cette fin : aucun anti-rejeu à travers
deux incarnations propres ou reboot n'est revendiqué.

## Frontières de confiance et blocage du chemin positif

```mermaid
flowchart LR
    P[Politique Ed25519 et journal locaux] --> E[Moteur QUIC mTLS existant]
    E --> H[Cycle Community HOLD existant]
    A[Autorité indépendante actuelle et révocation] -.-> E
    R[Propriétaire unique du namespace LAB] --> T[TUN et routes privés réellement détenus]
    E -.-> R
    T -.-> O[OpenVPN positif et ACL effectives]
    H -.-> O
    O -.-> C[Trafic bidirectionnel puis Connected corroboré]
```

Les pointillés sont des raccordements absents, sans autorisation implicite.
L'inspection de `PolicySource` dans `src/lib.rs` trouve une source locale
document/signature/clé et journal. `kvp-policy::VerifiedPolicy::check_current`
compare les octets et révisions au journal local et l'heure ; son contrat indique
explicitement l'absence d'ancrage indépendant contre restauration complète.
Le nouveau propriétaire de ressources ne résout pas cette actualité indépendante
ni la livraison de révocation du certificat ou du principal. Il ne fabrique pas
une attestation à partir des mêmes fichiers.

Le `client_auth` OpenVPN existant n'a pas de décision positive ; le runtime
serveur compose l'identité mTLS et le grant exact en HOLD. Le contrôleur actif
Linux historique utilise son propre grant fixture de banc et les routes
`ClientRoute` du moteur contiennent aussi un `next_hop`, absent du contrat de
routes directes de ce nouveau propriétaire. Copier seulement leurs préfixes
perdrait une contrainte signée. Aucune de ces différences n'est masquée par une
conversion automatique, une autorité de test ou une libération HOLD.

**Critères restant nécessaires au premier provider :** autorité indépendante
authentifiée de révision/révocation et certificat/principal, liaison exacte de
la génération mTLS à la session OpenVPN, adaptation conservant le contrat de
route et ACL, raccordement du propriétaire commun avant effet, puis véritable
TUN/transport sous Community maintenu, trafic bidirectionnel et observation
moteur fraîche de tous ces faits. Arrêt, révocation, expiration et nettoyage
doivent être démontrés sur cette même chaîne. Cette campagne ne les remplace pas.

## Provenance, essais et échecs conservés

Commits fonctionnels :

- `d3099f0` : propriétaire unique, TUN, routes, outil local et banc natif ;
- `245b85d1dfc81ec904ea8b003fda5bcca6c4b4a6` : révision source Windows transmise explicitement au runner WSL ;
- `51d0f9103e5541d2a5994ae325e03709277971f9` : TUN levé avant routes, attributs contrôlés et différences de baseline conservées.

Compilation et tests Linux avec Rust/Cargo 1.93.1 sous WSL Ubuntu 26.04.
Ni VM ni hyperviseur ne sont utilisés. Le binaire natif final exécuté porte
SHA-256 `201e654198deec9aea4368f6ec4a0a4a701df148ac6098f24c4039acc4be2745`.
Les SHA-256 des trois sources et le HEAD source figurent dans la preuve.
Ce relevé local vérifie la provenance de travail ; il n'est pas une attestation
cryptographique indépendante.

Deux échecs préparatoires précèdent toute création de namespace réseau : Git WSL
ne résolvait pas le gitdir absolu Windows du worktree lié, puis l'artefact était
dans le target ignoré du cwd initial. La révision est désormais vérifiée par Git
Windows puis fournie explicitement. Le premier artefact, compilé depuis les
sources du worktree, a été copié sans suppression ; la construction corrigée
emploie ensuite un target absolu dans ce worktree. Aucun fichier suivi du cwd
initial n'a été modifié. Ces deux échecs sont conservés en JSON séparés.

La première campagne effective, `native-attempt03.json`, est **FAIL** : la
réservation refuse la route sur le TUN DOWN, puis le parent diffère de son
baseline. La campagne s'arrête au premier scénario. Elle ne conservait que des
digests parent, sans champs divergents : **cause de cette différence indéterminée**.
La lecture seule ultérieure trouve `lo`, `eth0`, `dummy0`, aucun lien de notre
banc, et deux collectes identiques. Cela ne démontre pas rétroactivement la
cause de l'échec. Aucun objet du parent n'a été supprimé et le critère d'égalité
n'a pas été normalisé ni assoupli.

La campagne corrigée `native-attempt04.json`, source `51d0f91`, est **PASS** :
cinq namespaces réseau/montage neufs, cinq codes 0, baseline parent strictement
identique après chaque scénario et en fin de campagne. Le runner conserve
désormais les chemins des champs divergents et leurs digests, sans exporter
l'inventaire hôte. Ce succès n'annule pas l'échec précédent.

| Scénario natif | Preuve et état final dans son namespace jetable |
| --- | --- |
| `global_conflicts` | Concurrent autre montage refusé ; deux tuples disjoints simultanés, chevauchements inter-organisations/providers et tuple partiellement conflictuel refusés sans effet ; retrait par FD de chaque TUN/routes ; rejeu refusé dans l'incarnation ; fin propre, baseline exact, réouverture propre |
| `crash_tombstone` | SIGKILL réel après TUN/route ; TUN/routes retirés par fermeture noyau, témoin conservé ; reprise autre montage refusée sans nettoyage |
| `drift_quarantine` | Route blackhole du seul test en table 4242 ; observation, retrait et fin refusés ; route étrangère et témoin conservés, TUN retiré à la sortie du processus ; reprise refusée |
| `failed_tun` | `/dev/net` masqué par tmpfs dans le seul montage privé ; création TUN réellement impossible ; refus persistant, témoin conservé et reprise refusée |
| `eof_quarantine` | TUN/route libérés, puis EOF sans `finish` ; témoin conservé et reprise refusée |

Dans les quatre scénarios de quarantaine, `baselineRestored=false` est attendu :
le témoin, et la route étrangère dans son scénario, restent volontairement dans
le namespace jetable. Le runner vérifie exactement ces différences. Leur
disparition avec le namespace n'est pas une récupération durable qualifiée.

Les preuves sont sous [evidence/global-owner-20261106](evidence/global-owner-20261106/).
Les résultats complets de compilation/tests/lint et leurs empreintes sont
consignés dans `checks.json` et `command-results.json` ; le journal brut final
de tests est `server-tests-final.log`.

Les premières enveloppes shell de tests et Clippy ont terminé avec code 1 sur
`exit: : numeric argument required`, après impression de résultats réussis.
Leur statut global n'est pas annoncé PASS ; `server-tests.log` et `clippy.log`
conservent ces sorties Cargo, dont le code individuel n'était pas capturé.
La vérification finale utilise `subprocess.run` avec argv et environnement
explicites et enregistre directement chaque `returncode`, sans conversion
de variable shell à travers PowerShell/WSL.

| Vérification finale de cette branche | Résultat observé | Portée |
| --- | --- | --- |
| `cargo test --locked --offline -p kvp-server` | Code 0 ; **40 réussis**, 0 échec, 0 ignoré | 20 bibliothèque, 2 double écoute, 2 approbation, 1 promotion, 15 processus ; mTLS/HTTP loopback et politiques fixtures dans les tests existants, sans provider positif |
| `cargo clippy --locked --offline -p kvp-server --lib --bin kvp-global-owner-lab -- -D warnings` | Code 0 | Bibliothèque et nouveau binaire, pas toutes les anciennes cibles |
| `cargo fmt -p kvp-server --check` | Code 0 | Format Rust |
| Syntaxe Python, empreintes sources et binaire natif | Code 0 | Correspondance exacte avec `native-attempt04.json` |
| Runner natif corrigé | Code 0 ; **5 scénarios** | Objets TUN/routes et processus Linux réels, baselines parent strictement identiques ; OpenVPN et trafic non exercés |
| `git diff --check` | Code 0 | Diff propre ; pilote relu propre au HEAD initial |

Environnement relevé : noyau `6.18.33.2-microsoft-standard-WSL2`, Python Linux
3.14.4, Rust/Cargo 1.93.1, iproute2 6.19.0 avec libbpf 1.6.3. Les tests ne
prouvent aucune compilation Windows ni fonctionnement d'un moteur OpenVPN.

## Reproduction et limites

Depuis la racine du worktree WSL, fournir le chemin absolu réel de celui-ci :

```sh
export CARGO_HOME=/mnt/c/Users/zhounsah/.cargo
export CARGO_TARGET_DIR=/mnt/c/Users/zhounsah/AppData/Local/KermariaVPN/BuildRuns/s12-7-first-provider-20261106/source/crates/kvp-server/target/first-provider
export TMPDIR=/tmp CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0
cargo test --locked --offline -p kvp-server
cargo clippy --locked --offline -p kvp-server --lib --bin kvp-global-owner-lab -- -D warnings
cargo fmt -p kvp-server --check
KVPN_GLOBAL_OWNER_LAB=LAB_ONLY python3 crates/kvp-server/tests/global_resource_owner_native.py \
  --source-head REVISION_COMPLETE_VERIFIEE_PAR_GIT_WINDOWS \
  --binary "$CARGO_TARGET_DIR/debug/kvp-global-owner-lab" \
  --output crates/kvp-server/evidence/global-owner-20261106/nouvelle-recette.json
```

Lancer une nouvelle campagne seulement pour un nouveau critère ou une correction
de code à vérifier. Le retour principal est le retrait des seuls FD possédés et
`finish` après vérification. En cas de crash/dérive : quarantaine, aucun retrait
de tiers, fin des seuls processus du scénario puis disparition des namespaces
anonymes. Le runner borne chaque scénario, récolte ses processus et contrôle le
parent ; il ne restaure ni VM ni état global. Aucun bridge/veth vers le parent,
NAT, route par défaut, resolver écrit ou clé privée n'est employé.

Les collectes netlink via iproute2 sont successives, bornées à 64 Kio par requête
et deux secondes par commande ; ce ne sont pas des snapshots noyau atomiques.
Un acteur privilégié peut ignorer l'exclusion, modifier/remplacer les objets ou
effectuer un aller-retour invisible entre lectures. Le module ne prétend pas
résister à root hostile. Les règles, routes et résolveur observés ne constituent
ni ACL de trafic ni autorité complète de DNS. Pas d'anti-rollback indépendant,
persistance de reboot, qualification Windows ou propriété des autres namespaces.

Aucun code GPL/OpenVPN n'est incorporé, aucune primitive cryptographique n'est
réimplémentée. Les primitives utilisées sont les API standard du noyau, iproute2
et `ring` déjà présent pour l'aléa et les digests. Références primaires :
[TUN/TAP Linux](https://kernel.org/doc/html/latest/networking/tuntap.html),
[isolation des sockets abstraites](https://www.man7.org/linux/man-pages/man7/network_namespaces.7.html).

Production HOME.BZH, pilotes Windows, hyperviseurs globaux et 10E restent hors
périmètre. Aucun refus d'exécution n'a été contourné. Les seules modifications
hors `crates/kvp-server/**` sont les trois documents d'état demandés dans ce
worktree ; API, Web et les autres composants n'ont pas été édités.
