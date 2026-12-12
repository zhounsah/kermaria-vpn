# Banc OpenVPN Community natif TUN/L3 — LAB_ONLY

> Ce document décrit le contrôleur Python historique, conservé sans changement.
> Le [banc Rust actif](RUST_ACTIVE_LAB.md) réutilise ses préparations et assertions,
> avec un adaptateur de processus qui délègue tout le management à Rust.

Lot indépendant créé depuis `e11fdbb58ee9cc9237be21a388e6727fe4cdfacb`,
branche `codex/s12-openvpn-native-lab`. Le pilote n'est pas modifié.
Ce banc de tests lance deux vrais processus OpenVPN Community externes sous
Linux. Il ne raccorde aucune autorité ni admission Kermaria.

## Topologie et frontières

Trois namespaces réseau anonymes sont créés par `unshare(CLONE_NEWNET)` dans
des enfants dédiés. Chaque namespace neuf ne contient que loopback ; son
descripteur et son inode sont conservés. Un troisième namespace fabrique une
paire veth, dont les deux extrémités sont déplacées vers les namespaces des
pairs. Aucun lien n'est créé dans le namespace de l'appelant. Aucun bridge,
NAT, forwarding ou accès externe n'est configuré. Les enfants gardiens restent
détenus jusqu'à la fin : pas de réutilisation de PID avant récolte, pas de
namespace nommé, de service ou de montage persistant.

| Ressource | Pair serveur | Pair client |
| --- | --- | --- |
| Transport veth isolé | `192.0.2.1/30` | `192.0.2.2/30` |
| UDP lié à une adresse explicite | `192.0.2.1:21194` | `192.0.2.2:21194` |
| TUN point à point | `10.253.0.1` → `.2` | `10.253.0.2` → `.1` |
| Adresse source du trafic sur loopback | `10.254.0.1/32` | `10.254.0.2/32` |
| Route de données exacte | `10.254.0.2/32 dev kvptun` | `10.254.0.1/32 dev kvptun` |

Les routes principales doivent être exactement la route de transport `/30`,
la route de pair TUN `/32` créée par le noyau et la route privée de données
`/32` ajoutée par le banc. Passerelle, next-hop, multipath, doublon, route
supplémentaire et élargissement sont refusés. L'absence de route par défaut
IPv4/IPv6 est contrôlée dans toutes les tables. Les éventuelles adresses IPv6
du TUN doivent être locales au lien. Les données ne sont pas poussées par le
serveur : `route-noexec` réserve au banc l'ajout de ses deux routes exactes.

## Matériel de test et licence

OpenSSL génère deux feuilles EC P-256 **auto-signées**, indépendantes, valables
un jour, avec `CA:FALSE`, `digitalSignature` et EKU respectivement serveur et
client. Chaque pair épingle l'empreinte SHA-256 de l'autre via
`peer-fingerprint` et vérifie son EKU via `remote-cert-tls`. Aucun certificat
de CA, enrôlement, AD, magasin Windows ou procédure de VM n'est utilisé.
Ces identités éphémères ne sont pas des identités/principaux Kermaria.

Le dossier de travail est créé exclusivement sur `/dev/shm` dont le type
`tmpfs` est vérifié, avec permissions privées et `umask 077`. Certificats,
clés et configurations restent dans ce dossier puis sont supprimés dans le
nettoyage. Aucune clé, empreinte de certificat, configuration, sortie OpenSSL,
sortie brute management ou sortie brute OpenVPN n'est enregistrée ni affichée.
Le cache management est une mémoire privée temporaire du processus ; le banc
en extrait uniquement des booléens et motifs constants. Il ne crée aucun
fichier de journal. Le tmpfs peut dépendre du swap et des captures mémoire de
l'hôte : aucune garantie d'effacement physique n'est revendiquée.

TLS minimum **et maximum 1.3**, AES-256-GCM et compression interdite sont
imposés. Le banc refuse un binaire incapable de cette configuration ; aucun
repli TLS n'est prévu. L'observation du message `Control Channel: TLSv1.3`
est exigée sur chacun des deux canaux management authentifiés. L'état déclaré
`CONNECTED` seul ne suffit pas : les handles TUN, sockets, routes et paquets
doivent également être observés.

Le banc externe Python et le contrôleur Rust actif LAB_ONLY acceptent deux
binaires Community identifiés chacun par sa version et son SHA-256. La sonde
Rust passive conserve sa référence d’origine.

| Binaire externe | SHA-256 |
| --- | --- |
| Community 2.7.8, build du [README](README.md) | `41f20c1c6703a5bc6dae8074f5cd680ce8218b22f9121cadf9f5127cae18b90b` |
| Community 2.7.0, [paquet Ubuntu 26.04 amd64](https://archive.ubuntu.com/ubuntu/pool/main/o/openvpn/openvpn_2.7.0-1ubuntu1.4_amd64.deb) | `06d101129eec1816fe2f79910c292a33da2779e06e073dbc4de295ad6dc93ff6` |

Le banc le conserve ouvert, vérifie son empreinte, puis l'exécute via ce
descripteur. Le build expose OpenSSL 3.5.5 ; aucune archive, bibliothèque ou
source GPL n'est ajoutée au crate ni liée à Kermaria. OpenVPN reste un programme
externe GPLv2 avec ses exceptions ; toute future redistribution doit conserver
ses obligations. Python utilise uniquement sa bibliothèque standard.

Références amont : [manuel OpenVPN](https://openvpn.net/community-docs/community-articles/openvpn-2-6-manual/),
[options TLS 2.7.8](https://github.com/OpenVPN/openvpn/blob/v2.7.8/doc/man-sections/tls-options.rst),
[canal management 2.7.8](https://github.com/OpenVPN/openvpn/blob/v2.7.8/doc/management-notes.txt),
[licence](https://github.com/OpenVPN/openvpn/blob/v2.7.8/COPYING).

## Supervision et nettoyage

Le superviseur Rust existant et `run_with_authority` restent des chemins de
refus : ils ne libèrent pas HOLD et ne peuvent donc pas fournir un banc positif.
Le banc indépendant reprend leurs contrôles de socket Unix privée,
`SO_PEERCRED` PID/UID, enfant direct, lectures bornées et arrêt/récolte.
Il n'appelle pas ces fonctions Rust et n'en modifie pas le contrat. Le code
Python de test est lancé par une cible d'intégration Rust ; il n'est pas
exporté comme provider ni compilé dans le moteur.

Le nouveau banc libère HOLD uniquement pour les deux configurations fixes
qu'il vient de créer. Il vérifie l'inode réseau et l'image du processus vivant,
le handle TUN dans `/proc/<pid>/fdinfo`, l'index et le type du lien par netlink,
ainsi que l'inode de la socket UDP détenue par ce processus et son adresse
locale exacte. Le canal management est une socket Unix privée sans listener
TCP ; aucune écoute publique n'est créée.

Les commandes ont des délais de huit secondes, la connexion management cinq,
ses lectures deux, le handshake vingt. Une enveloppe `timeout` borne chaque
scénario à 75 secondes. Les processus directs reçoivent SIGTERM puis SIGKILL
si nécessaire, et sont récoltés avant les contrôles de restauration. Le lien
veth n'est supprimé qu'après vérification de son index dans les namespaces
détenus. Les routes et TUN non persistants disparaissent avec le handle détenu
par OpenVPN ; le banc n'efface pas arbitrairement un lien TUN remplacé.

Après le scénario positif, la photographie des deux namespaces doit d'abord
égaler celle précédant le lancement OpenVPN. Après chaque scénario, les trois
namespaces doivent retrouver leurs baselines initiales, puis les gardiens
sont récoltés et les descripteurs fermés. La baseline des liens, adresses et
routes IPv4/IPv6 du namespace appelant doit aussi être identique. Les compteurs,
durées de validité et âges de cache ne sont pas comparés. Le trafic exige deux
réponses ICMP dans chaque sens, avec source privée explicite, et une progression
d'au moins quatre paquets RX **et** TX sur chacun des deux TUN.

Tout retour d'erreur reste un échec, même si le nettoyage réussit. Une preuve
de nettoyage absente ou incomplète fait échouer le test. SIGTERM/SIGINT
déclenchent le nettoyage ; `PR_SET_PDEATHSIG` ferme les enfants en cas de mort
du parent. La récupération après SIGKILL du banc, crash de l'interpréteur ou
de l'hôte n'est pas qualifiée : un dossier tmpfs peut alors subsister jusqu'à
traitement explicite ou arrêt de l'environnement. Aucun balayage global ni
nettoyage d'une autre instance n'est effectué. Root, noyau, outils système,
bibliothèques et absence de modification hostile par un autre root sont des
hypothèses de confiance de ce laboratoire.

## Commandes exécutées

Le 6 novembre 2026, sous WSL Ubuntu 26.04, noyau
`6.18.33.2-microsoft-standard-WSL2`, root, Python 3.14.4,
Rust et Cargo 1.93.1. Depuis le worktree :

```sh
cd /mnt/c/Users/zhounsah/AppData/Local/KermariaVPN/BuildRuns/s12-openvpn-native-lab
export CARGO_HOME=/mnt/c/Users/zhounsah/.cargo

cargo test --locked --offline --manifest-path crates/kvp-openvpn/Cargo.toml
cargo test --locked --offline --manifest-path crates/kvp-openvpn/Cargo.toml --all-features
cargo fmt --manifest-path crates/kvp-openvpn/Cargo.toml -- --check
cargo clippy --locked --offline --manifest-path crates/kvp-openvpn/Cargo.toml --all-targets --all-features -- -D warnings

export KVP_OPENVPN_NATIVE_TUN=LAB_ONLY
export KVP_OPENVPN_BINARY=/tmp/kvp-openvpn-community-lab/source/openvpn-2.7.8/src/openvpn/openvpn
cargo test --locked --offline --manifest-path crates/kvp-openvpn/Cargo.toml \
  --test linux_native_tun -- --ignored --nocapture --test-threads=1

git diff --check
git diff --cached --check
git status --porcelain=v1
```

Les deux essais natifs sont ignorés par défaut. Sans la variable opt-in exacte,
le banc refuse avant toute création de ressources. Aucune installation de
paquet, modification de VM, interrogation Hyper-V ou opération HOME.BZH n'a
été nécessaire. Aucun refus de politique d'exécution n'a été rencontré ; les
refus TLS et délais ci-dessous sont les résultats attendus des scénarios.

## Résultats et portée

| Validation finale | Résultat | Nature de preuve |
| --- | --- | --- |
| Suite ordinaire sans feature | 20 tests réussis, 5 ignorés | Parseurs, contrats et 8 groupes de fixtures Python ; aucun tunnel implicite |
| Suite avec toutes les features | 26 tests réussis, 5 ignorés | Inclut 6 essais du superviseur avec faux backend |
| Banc natif positif | 1 test réussi | Deux processus OpenVPN, TLS 1.3, TUN/L3, sockets privées et trafic réels |
| Banc natif dégradé | 1 test, 7 scénarios réussis | Vrais arrêts partiels, rejet de pin, mort du backend, perte management et délai sans client |
| Format et Clippy strict | Réussis | Pas de warning Rust |

Sorties pertinentes du banc positif :

```text
LAB_ONLY stage=complete rollback_verified=true material_removed=true
LAB_ONLY tls=1.3 handshakes=2 tun_owned=2 icmp_each_direction=2/2 product_admission=false
```

Les défauts `after-material`, `after-server`, `after-routes`, `wrong-peer`,
`backend-exit`, `management-loss` et `no-client` doivent tous produire
`rollback_verified=true material_removed=true`, puis un refus vérifié par
le test Rust. `wrong-peer` exige le diagnostic de rejet d'empreinte issu du
vrai OpenVPN ; un simple timeout ne valide pas ce scénario. `no-client`
vérifie l'expiration du délai handshake sans créer de second backend.

Pendant le développement, le premier collecteur TLS échouait fermé car
`mute 3` supprimait le message de preuve. La version finale désactive cette
limitation dans le cache privé et attend les deux preuves TLS. Une première
attente du cas de mauvaise empreinte a aussi révélé qu'un timeout ne suffisait
pas à attester son rejet ; le collecteur exige maintenant le motif précis.
Ces échecs intermédiaires avaient restauré les baselines et supprimé le
matériel ; ils ne sont pas comptés comme tests finaux réussis.

**Acquis : interopérabilité native isolée OpenVPN Community TUN/L3.**
**Non acquis : admission Kermaria, principal/organisation/ACL signés,
révocation opérationnelle, PKI Kermaria, état produit Connected, intégration
serveur/API/UI, Windows, route/DNS de poste réel ou qualification de production.**
La phase 10E reste suspendue. Le banc n'autorise aucun changement de ces états.
