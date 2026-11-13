# Sprint 12.5 — contrôleur Rust OpenVPN actif LAB_ONLY

Base vérifiée propre : `fca8da3b9f4761d5f0db1aa6fb37c66460e106f4`, qui contient
le cycle Rust `d4fab2b`. Branche `codex/s12-openvpn-rust-active-lab`, worktree
`C:\Users\zhounsah\AppData\Local\KermariaVPN\BuildRuns\s12-openvpn-rust-active-lab`.
Écritures limitées à `crates/kvp-openvpn/**`. Pilote non modifié et aucune
intégration effectuée. Les états globaux `docs/ETAT_IMPLEMENTATION.md` et
`backlog/LOTS_CODEX.md` sont laissés au coordinateur, conformément à ce scope.

**Acquis : un contrôleur Rust de laboratoire active deux vrais OpenVPN externes,
avec autorité de test signée, TLS 1.3, TUN/L3, ICMP bidirectionnel et rollback
vérifiés. Non acquis : provider Kermaria admis dans le produit.**

## Chemin de confiance et contrôles avant libération

```mermaid
flowchart LR
    H[Python : laboratoire de confiance] --> I[Émetteur Ed25519 éphémère OpenSSL]
    I --> G[Octets du grant signé]
    H --> A[Ancre publique fournie séparément]
    G --> R[Rust : vérification ring]
    A --> R
    R --> V[FD image + memfd config + netns vérifiés]
    V --> O[Enfant direct OpenVPN en HOLD]
    O --> P[Canal Unix SO_PEERCRED PID/UID]
    P --> B[Rust : hold release, log, state, stop]
    H --> N[Namespaces, veth, matériel, routes, assertions]
    B --> N
```

Le nouveau module `supervisor::active_lab` et le binaire
`kvp-openvpn-active-lab` exigent la feature `lab-probe` ; l'activation exige
aussi `KVP_OPENVPN_RUST_ACTIVE=LAB_ONLY`. Les entrées `supervise`, `HeldBackend`,
`run`, `run_with_authority` et `client_auth::Authority` conservent leurs
contrats de refus. Aucun appel moteur, API, SCM, serveur ou UI n'est ajouté.

La signature Ed25519 est vérifiée par **ring**, sans primitive cryptographique
réimplémentée. L'ancre brute de 32 octets est une entrée séparée du document
et de sa signature ; le banc la crée avec OpenSSL, dans son répertoire privé.
Il n'existe aucune ancre produit embarquée. Émetteur, organisation et principal
de test sont des fixtures explicitement `LAB_ONLY`, sans mTLS Kermaria.

Le document JSON signé est limité à 4 Kio, refuse doublons et champs inconnus,
et lie exactement :

- domaine `KVP_OPENVPN_ACTIVE_LAB_V1`, organisation `LAB_ONLY`, principal du rôle
  1 ou 2 et permission fixe `isolated-p2p-only` ;
- périphérique/inode du namespace, rôle serveur/client point à point ;
- date d'émission non future et expiration stricte, durée maximale de 60 s ;
- nonce de 32 octets en hexadécimal, créé exclusivement dans le répertoire
  privé ; une autorité consommée reste refusée jusqu'à suppression du matériel
  par le banc ;
- SHA-256 exact de la configuration, feuille locale DER et pin de feuille du
  pair ; les deux empreintes de feuille doivent différer ;
- seule route de données du rôle, `10.254.0.{pair}/32`, et liste DNS vide.

`ManagedBackend::launch_checked` ouvre l'image et scelle la configuration
avant d'appeler la vérification ; ces mêmes FD sont exécutés. Rust calcule
l'empreinte du FD image et exige le binaire Community 2.7.8 déjà qualifié :

```text
41f20c1c6703a5bc6dae8074f5cd680ce8218b22f9121cadf9f5127cae18b90b
```

La configuration doit être **exactement** le gabarit fixe point à point du
banc : UDP4 lié à `192.0.2.1/2:21194`, TUN `kvptun`, adresses `10.253.0.1/2`,
TLS minimum et maximum 1.3, AES-256-GCM, compression interdite, EKU du pair,
pin explicite, absence de scripts/plugins/includes/daemon/pull/bridge/TAP et
`route-noexec`. Certificat et clé sont inline dans le memfd scellé ; aucun
chemin de matériel mutable n'est transmis au backend. Tout octet supplémentaire
est refusé, même signé. Le DER du certificat doit correspondre au grant.
OpenSSL vérifie le décodage, au moins 60 s de validité restante et l'égalité
des clés publiques extraites de la feuille et de la clé privée. OpenVPN
vérifie ensuite la validité TLS, l'EKU et la possession de clé du pair.

Avant le spawn, Rust refuse le namespace de PID 1, exige exactement `lo` et
une veth `wire`, leurs adresses IPv4 attendues, la seule route principale de
transport `/30`, et aucune route par défaut IPv4/IPv6 dans toutes les tables.
Les IPv6 d'interface doivent être de scope host/link. Le banc atteste en plus
que les trois namespaces sont neufs et que les deux veth ont été déplacées
depuis le troisième namespace détenu. Aucun lien n'est créé dans le namespace
hôte ; aucun NAT, bridge, forwarding ou accès externe n'est configuré.

Après provenance PID/UID/image/netns, HOLD, absence de TUN/socket IP du backend
et version déclarée 2.7.8, Rust recontrôle la durée du grant puis envoie
`hold release`. Ce chemin point à point n'utilise pas `management-client-auth`
ni `client-auth-nt` ; il n'admet aucun client dans un serveur multi-client.
Le flag HOLD reste actif pour les redémarrages : aucune seconde libération
n'est possible et toute reconnexion/notification inattendue ferme la session.

## Observation active, arrêt et frontières

Le contrôleur Rust observe `log 100` et `state` sur le même lecteur, avec
lignes, nombre de lignes et temps bornés. Il exige une vraie ligne TLS 1.3
et l'état backend CONNECTED ; la preuve TLS est conservée pour cette session
sans reconnexion, car le cache circulaire finit par évincer le handshake.
Ces valeurs décrivent OpenVPN et ne deviennent jamais `Connected` Kermaria.
Un message de rejet de pin est distingué d'un timeout par un motif constant.

L'expiration est contrôlée en temps système et monotone ; les deux flux
management sont bornés à l'expiration signée exacte. Le binaire appelle
`poll` toutes les 100 ms et impose un délai handshake de 15 s. Une erreur
d'observation consomme la session, ferme le canal, termine et récolte l'enfant,
puis retire seulement les objets management dont les inodes correspondent.
EOF/stop du contrôle privé du banc arrête également le backend. Ce protocole
stdin ne véhicule aucune commande management arbitraire. Le chemin d'arrêt
partagé utilise la terminaison forcée ; drainage gracieux non qualifié.

Python prépare le matériel éphémère et la topologie, signe le grant, ajoute
les routes exactes et exécute les assertions du [banc natif](NATIVE_TUN_LAB.md).
`rust_active_lab.py` substitue uniquement son adaptateur de backend aux
fonctions du module historique importé dans ce processus. Il ne crée aucune
socket management, n'écrit aucune commande OpenVPN et n'appelle pas le
constructeur du backend Python historique. Les assertions `/proc` et netlink
attestent les TUN, les sockets UDP détenues et leurs binds, les index, les
adresses, l'ensemble des routes, les réponses ICMP et les compteurs RX/TX.
Ces preuves de ressources actives sont des assertions Python du banc,
pas un collecteur d'ownership produit intégré à Rust.

Le positif exige ICMP **2/2 dans chaque sens** et au moins quatre paquets RX
et TX supplémentaires sur chacun des deux TUN. Après l'arrêt des deux
contrôleurs : aucun PID backend, aucun sous-répertoire/socket management de
ces contrôleurs ; baselines pré-OpenVPN restaurées. Puis retrait de la veth
détenue, restauration des trois namespaces et de la baseline hôte, fermeture
des gardiens/FD, suppression du répertoire tmpfs. Le nettoyage final du matériel
ne peut pas masquer une socket Rust résiduelle : elle est contrôlée auparavant.
Les sorties ne contiennent que motifs constants, booléens, compteur ICMP et
PID local ; jamais clé, certificat, empreinte privée de test ou flux brut.

## Validation du 6 novembre 2026

WSL Ubuntu 26.04, root, Linux `6.18.33.2-microsoft-standard-WSL2`, Rust/Cargo
1.93.1, Python 3.14.4 et OpenSSL 3.5.5. Builds dans `/dev/shm` pour conserver
les permissions Linux réelles et éviter `/tmp` saturé ; aucun paquet installé.

| Essai | Résultat | Nature de preuve |
| --- | --- | --- |
| Suite sans feature | 20 réussis, 5 opt-in ignorés | Contrats/parseurs/fixtures existants |
| Suite toutes features | 38 réussis, 8 opt-in ignorés | Inclut 3 groupes de signatures/grants et refus sans opt-in ; 14 tests faux backend conservés |
| Nouveau positif natif | 1 réussi | Deux vrais OpenVPN, autorité de test, Rust management, TLS 1.3, TUN, ICMP, teardown |
| Positif avec seulement `lab-probe` | 1 réussi | Même tunnel réel sans compiler `test-backend` |
| Nouveau dégradé natif | 1 test, 20 scénarios | Refus et rollback réels ; émetteur et identités restent des fixtures |
| Régression HOLD native | 1 test, 3 modes réussis | Observation, deadline, backend tué ; deux vrais processus par mode, HOLD fermé |
| Format et Clippy strict | Réussis | Toutes cibles et features sous Linux |

Les 20 scénarios : `tampered-signature`, `wrong-signer`, `expired`,
`route-grant`, `dns-grant`, `namespace-grant`, `cert-grant`, `config-injection`,
`replay`, `after-server`, `after-routes`, `wrong-peer`, `backend-exit`, `expiry`,
`no-client`, `key-mismatch`, `tampered-config`, `controller-eof`, `active-expiry`,
`unqualified-binary`. Chaque scénario exige sa cause et la restauration.
`replay` libère une première instance puis l'arrête et réessaie les mêmes
octets signés ; le second lancement doit refuser. `wrong-peer` exige le
diagnostic réel de rejet de pin, pas une simple attente. `active-expiry`
attend l'expiration des deux contrôleurs après TLS et ICMP bidirectionnel et
exige les deux marqueurs Rust d'expiration ainsi que les enfants récoltés.

Sorties caractéristiques :

```text
LAB_ONLY stage=complete rollback_verified=true material_removed=true
LAB_ONLY tls=1.3 handshakes=2 tun_owned=2 icmp_each_direction=2/2 product_admission=false
LAB_ONLY rust_active=true management_python=false
LAB_ONLY active_traffic_before_expiry=true tls13=true icmp_each_direction=2/2
LAB_ONLY fault=active-expiry refusal_verified=true
```

Les premières mises au point ont échoué fermé : ordre d'arguments du faux
backend modifié puis rétabli, course entre délais handshake du banc et de Rust,
diagnostic de pin concurrencé par la fermeture de l'autre pair, puis éviction
du handshake dans le cache management. Les derniers essais utilisent les
corrections décrites ci-dessus ; ces échecs intermédiaires ne sont pas des PASS.

## Reproduction

Depuis le worktree, sous WSL :

```sh
export CARGO_HOME=/mnt/c/Users/zhounsah/.cargo
export CARGO_TARGET_DIR=/dev/shm/kvp-openvpn-active-target
export TMPDIR=/dev/shm CARGO_INCREMENTAL=0
export CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0
cargo test --locked --offline --manifest-path crates/kvp-openvpn/Cargo.toml
cargo test --locked --offline --manifest-path crates/kvp-openvpn/Cargo.toml --all-features
cargo fmt --manifest-path crates/kvp-openvpn/Cargo.toml -- --check
cargo clippy --locked --offline --manifest-path crates/kvp-openvpn/Cargo.toml \
  --all-targets --all-features -- -D warnings

export KVP_OPENVPN_BINARY=/tmp/kvp-openvpn-community-lab/source/openvpn-2.7.8/src/openvpn/openvpn
export KVP_OPENVPN_RUST_ACTIVE=LAB_ONLY
cargo test --locked --offline --manifest-path crates/kvp-openvpn/Cargo.toml \
  --all-features --test linux_rust_active -- --ignored --nocapture --test-threads=1
cargo test --locked --offline --manifest-path crates/kvp-openvpn/Cargo.toml \
  --features lab-probe --test linux_rust_active rust_signed_authority_tls13_tun_icmp_and_teardown \
  -- --ignored --nocapture --test-threads=1

export KVP_OPENVPN_RUST_HELD=LAB_ONLY
cargo test --locked --offline --manifest-path crates/kvp-openvpn/Cargo.toml \
  --all-features --test linux_rust_held -- --ignored --nocapture --test-threads=1
```

## Limites et suite du lot

- **NO-GO produit.** Pas d'ancre Kermaria indépendante, d'enrôlement, de principal
  attesté, de révocation continue/CRL, d'ACL multi-organisation appliquée ni
  d'admission serveur. La permission signée décrit uniquement la paire isolée
  du banc ; elle n'est pas un `EffectivePolicy` Kermaria. L'expiration testée
  n'est pas une preuve de révocation individuelle.
- Python installe les deux routes privées et observe les ressources actives ;
  réservation atomique Rust, contrôle continu des routes/ACL/DNS et binding
  d'ownership produit restent à intégrer. Aucun DNS n'est configuré ou testé.
- Un appelant de bibliothèque qui conserve `LabTunnel` sans appeler `poll` n'a
  pas de watchdog autonome. La qualification inclut le binaire superviseur
  qui reste actif. Une panne UDP silencieuse peut rester invisible jusqu'à
  l'expiration courte ; aucun keepalive de disponibilité n'est qualifié.
- Le registre de nonces est local au répertoire temporaire. Sa suppression,
  une restauration privilégiée ou la substitution de l'ancre ne sont pas
  couvertes par une protection durable contre rollback. Émetteur, compte,
  outils système et noyau sont de confiance dans ce laboratoire.
- Le FD image est hashé mais ses octets ne sont pas scellés ; un acteur
  privilégié/même UID qui réécrit l'image en place reste hors garantie.
  Photographies OS non atomiques ; pas de résistance à un autre root.
- Crash/SIGKILL du superviseur, panne hôte, descendants et récupération après
  crash ne sont pas qualifiés. PDEATHSIG reste celui du cycle partagé ; le
  matériel tmpfs peut subsister après une mort brutale et le swap n'est pas
  une garantie d'effacement physique. Aucun nettoyage global n'est effectué.
- Aucun essai/build Windows, nouveau pilote, hyperviseur, VM, HOME.BZH ou
  changement de protections. Phase 10E suspendue. Aucun refus d'exécution
  rencontré ou contourné ; les refus des scénarios sont applicatifs.
- La version Rust minimale déclarée reste 1.88 ; cette campagne compile
  seulement avec 1.93.1 et ne qualifie pas la chaîne 1.88.

## Dépendances et références

Les nouvelles dépendances directes sont optionnelles, uniquement `lab-probe` :
`ring 0.17.14` (licence déclarée `Apache-2.0 AND ISC`), `base64 0.22.1`,
`serde 1.0.229` et `serde_json 1.0.154` (`MIT OR Apache-2.0`). Le lockfile autonome
ajoute 31 paquets, sans changement du workspace produit. Résolution/build
offline depuis le cache présent ; aucun téléchargement. L'inventaire transitif,
SBOM et revue de distribution restent à traiter avant livraison commerciale.
OpenSSL est un outil externe système ; le binaire OpenVPN qualifié demeure
externe, sans source ni liaison GPL ajoutée au crate.

Références amont : [management 2.7.8](https://github.com/OpenVPN/openvpn/blob/v2.7.8/doc/management-notes.txt),
[TLS et vérification de certificat](https://github.com/OpenVPN/openvpn/blob/v2.7.8/doc/man-sections/tls-options.rst),
[licence OpenVPN](https://github.com/OpenVPN/openvpn/blob/v2.7.8/COPYING).
