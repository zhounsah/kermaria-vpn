# Propriétaire de ressources Linux — LAB_ONLY, 6 novembre 2026

Base vérifiée : `cdcb35b9462d4dc30b2e9d80c700107ed2b01816`, propre.
Branche distincte `codex/s12-machine-owner`, worktree
`C:\Users\zhounsah\AppData\Local\KermariaVPN\BuildRuns\s12-machine-owner\source`.
Le worktree pilote n'est ni édité, ni fusionné, ni déployé par ce chantier.
Écritures limitées à `crates/kvp-server/**` ; `kvp-openvpn`, le pilote NDIS,
la production HOME.BZH, les hyperviseurs et la phase 10E restent hors périmètre.

**Acquis : un collecteur natif et un propriétaire d'un tuple de ressources dans
un namespace Linux neuf. Non acquis : une autorité de propriété de toute la
machine, l'admission d'un provider ou un état `Connected` Kermaria.**

## Choix après inspection des voies existantes

L'autorité `f43c8b4`, dans `provider_authority.rs` et `status.rs`, observe les
objets du moteur sous son verrou. Son `PlanningAuthority::snapshot()` conserve
`None` : son inventaire partiel ne satisfait pas `ResourceSnapshot` de
`kvp-core`, qui exige toutes les organisations et tous les providers partageant
la machine. Un droit signé sur un préfixe ou suffixe n'en prouve pas la possession.

Sous Windows, les voies consultées sont `PilotMiniports`,
`NativeRouteTableReader`/`WindowsRouteSnapshotObserver`,
`WindowsIpv4RouteBackend`, `ProtectedNetworkJournal` et `WindowsCimNrptApi`.
Elles fournissent des identités PnP/LUID, des tables réelles et un journal
ciblé, mais aucune réservation globale commune. Le backend de routes ne peut
pas rendre atomiques comparaison et suppression ; une route identique recréée
par un tiers reste ambiguë. Le service emploie encore `UnavailableNrptApi` ; la
suppression conditionnelle native NRPT est refusée. Ces fichiers sont lus sans
édition ni nouvelle campagne Windows.

Le banc Linux `kvp-openvpn/tests/support/native_tun_lab.py` montre la voie des
namespaces et photographies réseau réelles. Il ne réserve pas le DNS. Le nouveau
propriétaire est indépendant de ce crate et n'exécute aucun OpenVPN.

Le LAB retenu est WSL Ubuntu 26.04.1 LTS, noyau
`6.18.33.2-microsoft-standard-WSL2`, Rust/Cargo 1.93.1 et iproute2 6.19.0.
Les capacités de création de namespaces anonymes et d'interface `dummy` ont
été vérifiées réellement. Aucun accès distant ou changement d'hyperviseur
n'est nécessaire. Le système de fichiers racine WSL était plein ; les
artefacts Cargo/TMPDIR utilisent le `target` isolé sur C:, et le journal LAB
utilise le tmpfs `/tmp`, vérifié comme tel.

## Contrat concret du propriétaire

`machine_owner_lab.rs` est compilé sous Linux ; son ouverture exige root,
des namespaces réseau **et** montage distincts de ceux de PID 1, et aucune
propagation de montage partagée/esclave. Le banc crée chaque paire par
`unshare --net --mount --propagation private`. Aucun lien physique, bridge,
NAT, veth vers l'hôte ou route par défaut n'est créé.

Le tuple est fixe, explicite et exclusivement LAB :

| Ressource | Objet natif ciblé |
| --- | --- |
| Interface | `kvpown0`, type `dummy`, alias `KVP-LAB-<nonce>`, ifindex observé ; génération IPv6 automatique désactivée pour cette interface |
| Route IPv4 | `10.254.231.1/32`, table principale, `dev kvpown0`, protocole `242`, sans passerelle |
| DNS | Fichier de résolveur privé, suffixe de recherche `owner.lab.invalid`, serveur `10.254.231.1` ; aucune requête DNS ni présence de serveur n'est attestée |

La mise en service du lien crée également la route multicast IPv6 locale
`ff00::/8` de cette interface. Elle est contrôlée exactement et disparaît à la
suppression de l'interface. Aucune route IPv6 unicast n'est autorisée.

Le banc monte un tmpfs propre de 4 Mio sur `/tmp` dans son namespace de montage,
puis provisionne un répertoire root 0700 et quatre fichiers root 0600 :
`journal`, `key` aléatoire de 32 octets, `identity` et `resolv.conf`. Il monte ce dernier sur
le chemin du résolveur dans son seul namespace de montage. Sous WSL, le lien
`/etc/resolv.conf` peut pointer vers `/mnt/wsl/resolv.conf` : la collecte vérifie
le chemin canonique, le montage unique et le couple device/inode du fichier
épinglé. Elle ne réécrit jamais le fichier résolveur de l'hôte.

Le provisionnement vérifie le support du parent avant de créer le répertoire
ou tout matériel. L'ouverture refuse les liens symboliques du chemin de stockage, les fichiers
non réguliers, les liens physiques multiples, les permissions de groupe/autres,
les propriétaires non root et un stockage autre que tmpfs. Les identités du
répertoire, du journal et du fichier DNS sont revérifiées sur les handles.

La collecte utilise `/usr/sbin/ip`, sans shell ni environnement hérité, pour
lire les liens détaillés, toutes les tables de routes IPv4/IPv6 et les règles
de routage des deux familles. Le fichier DNS et son montage sont lus réellement.
Les identités des namespaces et du stockage encadrent la collecte. Le namespace
initial doit contenir uniquement `lo`, aucune route et les seules règles
standard ; le DNS doit porter le baseline exact du banc. Une ressource ou règle
préexistante interdit la réservation, sans appropriation ni nettoyage.

Un `flock(LOCK_EX | LOCK_NB)` est conservé sur le **répertoire** pendant toute la vie
du propriétaire, de la collecte préalable au retrait final. Il réserve ensemble
les trois cibles ; une seconde instance réelle sur le même domaine reçoit
`reservation_busy`, y compris avant le premier effet. Le fichier DNS unique
monté et épinglé lie le domaine de stockage au namespace de montage. Un second
verrou sur le journal protège aussi son flux d'écriture. Le fichier `identity`,
authentifié par HMAC, ancre séparément les couples device/inode du répertoire,
du journal et du DNS, les namespaces et les ressources. Un journal substitué
est ainsi refusé pendant la première instance puis après sa fermeture. Ce verrou
est coopératif : il n'est imposé ni aux autres gestionnaires réseau ni à root.

## Journal, retrait et récupération

Chaque entrée JSON contient version, numéro d'enregistrement, numéro de requête,
nonce, boot ID, identités réseau/montage, ressources exactes, phase et tag
précédent. La chaîne est authentifiée par **HMAC-SHA256 de `ring`**, sans
primitive cryptographique réimplémentée. La clé ne sort ni dans les événements,
ni dans les preuves livrées, ni dans Git. Le journal est borné à 1 Mio.

La première requête porte le numéro 1 ; les suivantes doivent être contiguës,
avec un nonce nouveau. Une répétition, même après fermeture et réouverture du
processus, ne réapplique aucun effet. La réservation est refusée si les
ressources du journal ne correspondent plus au contrat de cette version.

Le cycle normal est :

```text
Reserved --fsync avant effet--> création interface/route/DNS
Active   --relecture exacte--> Releasing --fsync avant retrait-->
retrait ciblé + baseline natif exact --> Released
```

L'état `Active` n'est écrit qu'après relecture native des trois cibles. Le retrait
compare l'observation complète actuelle à celle capturée après création, sous
le même verrou. Il supprime la route exacte et cette seule interface, restaure
le contenu DNS privé puis exige le retour exact au baseline. Aucun `flush`.

Une divergence, un échec d'application ou un retrait incertain entraîne
`Quarantine` et interdit une nouvelle attribution. Un échec d'écriture ou de
synchronisation empoisonne l'objet journal : aucune poursuite normale. Une
ouverture trouvant `Reserved`, `Active` ou `Releasing` sans fin confirmée
enregistre `Quarantine` et **ne supprime aucun objet**. Le cas déjà quarantiné
reste refusé. Une autre identité de namespace/reboot, une mauvaise clé, une
chaîne altérée ou une fin incomplète sont refusées sans réparation automatique.

Quitter sans `release` ne nettoie pas implicitement. Les cas de crash conservent
les ressources et le journal tant que le namespace du scénario vit ; une reprise
du propriétaire y reste refusée. Le tmpfs privé et sa clé disparaissent avec le
namespace de montage à la sortie du scénario. La preuve publiée ne recopie pas
la clé. La comparaison parent vérifie également l'absence de nouveaux
répertoires de banc dans son propre `/tmp`. Une disparition finale
du namespace par le noyau ne constitue pas un rollback persistant qualifié.

Le binaire opt-in exige `KVPN_MACHINE_OWNER_LAB=LAB_ONLY`. Il reçoit uniquement
`provision <répertoire>` ou `serve <répertoire>`, puis des commandes locales
bornées `reserve <numéro> <nonce>`, `verify`, `release`, `quit`. Aucun endpoint
administratif distant ni shell arbitraire n'est ajouté. L'option de banc
`KVPN_MACHINE_OWNER_LAB_CRASH_AT` provoque une vraie sortie de processus 86 aux
points `intent_durable`, `interface_created` ou `route_created`. Ces fautes sont
explicitement distinctes de l'arrêt `SIGKILL` après activation.

## Vérification reproductible

Depuis la racine du worktree sous WSL, avec root **uniquement pour le banc
natif** ; les tests Cargo ordinaires n'exigent pas ces privilèges :

```sh
mkdir -p crates/kvp-server/target/machine-owner/tmp
export CARGO_HOME=/mnt/c/Users/zhounsah/.cargo
export CARGO_TARGET_DIR="$PWD/crates/kvp-server/target/machine-owner"
export TMPDIR="$CARGO_TARGET_DIR/tmp"
export CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0
cargo fmt -p kvp-server --check
cargo build --locked --offline -p kvp-server --bin kvp-machine-owner-lab
cargo test --locked --offline -p kvp-server
cargo clippy --locked --offline -p kvp-server --lib --bin kvp-machine-owner-lab -- -D warnings
KVPN_MACHINE_OWNER_LAB=LAB_ONLY python3 crates/kvp-server/tests/machine_owner_native.py \
  "$CARGO_TARGET_DIR/debug/kvp-machine-owner-lab" \
  --output crates/kvp-server/evidence/machine-owner-native-20261106/results.json
```

Le parent du banc demeure hors des namespaces jetables et compare son propre
inventaire réseau, ses règles et son résolveur avant/après. Les instantanés LAB
bruts, phases et empreinte du binaire sont conservés dans
[results.json](evidence/machine-owner-native-20261106/results.json). L'inventaire
réseau de l'hôte et les clés restent absents de ce fichier ; seuls ses digests
de comparaison y figurent. Les nonces constants des tests sont des fixtures.

| Essai natif | Observation vérifiée |
| --- | --- |
| `cycle_replay` | Création et relecture des trois cibles, concurrent refusé, retrait exact, rejeu numéro/nonce refusé sans écriture ni effet, seconde requête après réouverture réussie et retirée |
| `crash_active` | `SIGKILL` réel ; réouverture en quarantaine, objets inchangés, second redémarrage toujours refusé |
| `crash_intent` | Mort réelle après intention synchronisée ; aucun effet, reprise en quarantaine |
| `crash_interface` | Mort réelle après création du lien ; lien partiel conservé, reprise en quarantaine |
| `crash_route` | Mort réelle après création du lien et de la route ; DNS non appliqué, reprise en quarantaine |
| `route_drift` | Route remplacée avec métrique différente ; retrait refusé, aucun objet nettoyé |
| `dns_drift` | Contenu du fichier DNS modifié ; retrait refusé, contenu tiers conservé |
| `interface_replacement` | Interface supprimée/recréée sous le même nom ; retrait refusé, nouvel objet conservé |
| `journal_corrupt` | Fin de journal réellement incomplète ; ouverture refusée sans retrait |
| `journal_replaced` | Remplacement réel du chemin ; deuxième instance refusée par le verrou de répertoire, identité détectée et quarantaine sur l'ancien handle, refus persistant après fermeture, aucun retrait |
| `wrong_key` | Mauvaise clé réelle à la reprise ; authentification refusée |
| `wrong_namespace` | Même journal dans un autre namespace réseau ; reprise refusée |
| `baseline_conflict` | Interface préexistante ; refus avant journalisation et tout effet |
| `missing_dns_bind` | Absence de montage privé du résolveur ; ouverture refusée |
| `non_tmpfs` | Provisionnement refusé sur le volume d'artefacts non tmpfs, avant toute création de matériel |

Les quatre tests Rust du journal exercent concurrence sur vrai fichier,
anti-rejeu/transitions, mauvaise clé/altération/troncature/suppression
intermédiaire, changement de portée et échec réel d'écriture sur handle ouvert
en lecture seule. Ils complètent les essais OS et ne les remplacent pas.

Résultats finaux observés dans ce worktree après les corrections de revue :

| Vérification | Résultat | Portée |
| --- | --- | --- |
| Build du binaire LAB Linux | Code 0 | Source réellement exécutée dans les namespaces |
| `cargo test --locked --offline -p kvp-server` | Code 0, **37 tests**, aucun échec/ignoré | 17 bibliothèque, 2 double écoute, 2 approbation, 1 promotion, 15 processus ; inclut les refus de plan existants |
| Banc natif opt-in | Code 0, **15 cas** | Objets OS réels, crashs réels et retours/quarantaines observés ; réseau/résolveur et stockage parent inchangés |
| Clippy strict `--lib --bin kvp-machine-owner-lab` | Code 0 | Bibliothèque et nouveau binaire ; aucun résultat `--all-targets` revendiqué |
| Format Rust, syntaxe Python et diff Git | Codes 0 | Vérifications statiques |
| Revue GPT-6.1 High | Deux défauts corrigés puis absence de bloqueur signalé | Lecture de source ; aucune preuve native attribuée au relecteur |

Le [relevé des vérifications](evidence/machine-owner-native-20261106/checks.json)
lie ces résultats aux empreintes des sources et du rapport natif. Ce relevé
local n'est pas une attestation cryptographique indépendante.

La première compilation a révélé une erreur d'emprunt Rust, corrigée avant
exécution du binaire. La première campagne native a passé ses onze cas locaux
mais échoué à l'égalité globale de l'hôte. L'état avant/après de cette tentative
n'avait pas été sauvegardé : **cause indéterminée**, cette tentative reste un
échec. Une comparaison simple ultérieure était stable ; la relance de onze cas
puis les campagnes de quatorze et quinze cas ont constaté l'égalité exacte de l'hôte.
Le banc conserve désormais les champs/digests des différences en cas d'échec.
Ces succès n'établissent pas rétroactivement la cause de la première différence.

La revue a également trouvé deux défauts de la première implémentation : verrou
porté uniquement par l'inode remplaçable du journal, et contrôle tmpfs effectué
après provisionnement. Ils ont été corrigés par le verrou de répertoire,
l'identité authentifiée séparée, le contrôle avant création et le tmpfs privé
du scénario. Les cas natifs `journal_replaced` et `non_tmpfs` vérifient ces
corrections directement.

## Limites et état réellement fonctionnel

- **Natif testé :** ressources Linux jetables décrites ci-dessus, journal
  récupérable après mort du processus, détection de dérives observées et retrait
  normal exact. Le DNS testé est le fichier réellement monté du résolveur privé,
  pas une réponse DNS, du split DNS par suffixe ou une règle NRPT.
- **Prototype LAB :** réservation atomique du tuple entre participants de ce
  domaine sous `flock`. Les effets OS successifs ne sont pas une transaction
  noyau. Un tiers privilégié peut ignorer le verrou, remplacer un objet entre
  lecture et suppression ou effectuer un aller-retour invisible aux collectes.
  Les lectures netlink successives ne constituent pas un instantané atomique.
- **Non qualifié durablement :** tmpfs survit à un processus, pas au reboot ni à
  une coupure. `fsync` y est vérifié à l'exécution ; aucune endurance ou panne
  disque n'est démontrée. La clé et le journal sont locaux : suppression d'une
  fin complète, remplacement vide ou restauration ancienne ne disposent pas
  d'une ancre indépendante. Aucune résistance à root hostile n'est revendiquée.
- **Récupération conservatrice :** un bail inachevé reste en quarantaine, même
  si aucun effet ne subsiste. Pas de reprise automatique d'une propriété après
  crash, ni de commande de remise à zéro. Après substitution de journal, le
  verrou du répertoire et l'identité séparée interdisent la réouverture normale ;
  la confiance dans le répertoire root protégé et la clé locale reste nécessaire.
- **Non développé :** propriétaire Windows global, inventaire de tous les
  providers/organisations, réservation commune au moteur et aux gestionnaires
  Windows/Linux existants, binding signé exact organisation/provider/session,
  ancrage externe anti-rollback, qualification DNS de résolution et reprise
  durable après reboot. Aucun build ou essai Windows de ce nouveau lot.
- **Admission fermée :** l'autorité installée garde `snapshot() == None` ; ce
  module ne fabrique aucun `ResourceSnapshot` complet. Le motif
  `machine_ownership_unavailable`, les refus de plan, les protections de
  révocation et `Connected` restent inchangés. Aucune preuve de tunnel ou trafic
  VPN n'est fournie par une interface `dummy` et une route locale.

La documentation globale `docs/ETAT_IMPLEMENTATION.md` et le backlog restent à
intégrer par le responsable du pilote : les modifier dans cette branche aurait
dépassé le périmètre d'écriture explicitement demandé.
