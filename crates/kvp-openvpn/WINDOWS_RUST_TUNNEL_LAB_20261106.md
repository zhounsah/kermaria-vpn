# Tunnel Community Windows sous Rust — LAB_ONLY, 6 novembre 2026

La reprise du contrôleur maintenu sous bail est documentée séparément dans
[le rapport durable](WINDOWS_RUST_DURABLE_20261106.md). Les résultats ci-dessous
restent ceux de la campagne historique ; ils ne sont pas réétiquetés.

**GO limité : HOLD libéré par Rust sous grant Ed25519, vrai TLS 1.3/TUN/L3,
ICMP 3/3 dans chaque sens et teardown natif. NO-GO produit et supervision
durable : le marqueur Rust combinant `state` et logs TLS n'est pas acquis.**

Base exacte : `c6f85dd29cd057b0bc77233040634b7355498822`, incluant le HOLD
Community de `91e7ea6`. Branche `codex/s12-openvpn-rust-tunnel`, worktree
distinct `C:\Users\zhounsah\AppData\Local\KermariaVPN\BuildRuns\s12-openvpn-rust-tunnel\source`.
Toutes les modifications de ce chantier sont dans `crates/kvp-openvpn/**`.
Ce rapport est la mise à jour d'état locale autorisée ; aucun document global
ni dépôt pilote de travail n'est modifié.

## Tranche réelle

Le binaire `kvp-openvpn-windows-tunnel-lab`, derrière `lab-probe`, reprend
le prévol EXE/DLL épinglé, Authenticode local, la création suspendue dans un
Job kill-on-close, le secret management éphémère et la corrélation TCP/PID/
handle/heure de création déjà qualifiés par l'entrée HOLD historique.
Cette dernière reste passive. Les entrées produit restent fermées.

Le nouveau chemin lit, avec handles épinglés et tailles bornées, un document
JSON et sa signature détachée Ed25519. `ring` vérifie les octets exacts sous
une ancre de 32 octets fournie séparément du document. Les clés inconnues,
doublons JSON, signatures invalides, mauvais scope/rôle/VM/TAP, DNS non vide,
bail futur/expiré ou durée supérieure à 90 secondes sont refusés.

Le grant lie les deux empreintes de feuilles TLS DER SHA-256, l'empreinte EXE,
le rôle et le hash exact du profil. Rust reconstruit aussi chaque octet de ce
profil depuis un modèle fermé. Il impose le seul pair DEV, UDP 31285,
`10.253.125.0/30`, le TAP exact par GUID, TLS 1.3 min/max, AES-256-GCM,
épinglage réciproque, EKU client/serveur, compression interdite, aucun pull,
script externe, bridge, DNS, forwarding ou route par défaut. `dev tun` utilise
ici TAP-Windows6 en émulation L3 ; ni Wintun, ni DCO, ni NDIS Kermaria.

Un nonce de 256 bits est consommé par création exclusive d'un marqueur dans
un journal par compte DEV, conservé après arrêt et après échec. L'opérateur
vérifie les ACL et l'absence de reparse de ce répertoire. Ce journal n'est pas
un registre global produit, ni une garantie contre un administrateur hostile.
Le grant est revérifié juste avant `hold release`. Aucune commande management
libre n'est exposée : authentification, PID, HOLD, release, log, state, SIGTERM.

L'échéance murale et une échéance monotone suivent le bail. La surveillance
est bloquante dans le thread propriétaire, toutes les 200 ms, avec échanges
management bornés à deux secondes. Une échéance, perte d'identité/canal,
reconnexion ou erreur ferme le chemin. Une fermeture gracieuse est demandée
au backend authentifié, avec au plus trois secondes avant destruction du Job.
L'arrêt confirme la fin du processus et zéro membre actif dans le Job.
Ce sont des délais coopératifs Windows ; aucune garantie temps réel ni
watchdog de service indépendant n'est revendiquée.

La déclaration management de tunnel, les lignes TLS 1.3/AES-GCM et les
observations OS/ICMP restent des preuves de banc. Aucune écriture d'état
`Connected` dans le moteur, SCM, WPF, Web ou API Kermaria n'est ajoutée.

## Prévol et retour arrière fixés avant mutation

Hôte unique : `KERMARIA-SRV-01.home.bzh`.

| Rôle | VM ID | Invité | TAP |
|---|---|---|---|
| Serveur | `c31f4734-7a60-4851-8925-a4c70175a0e1` | `WIN-A23GHFAEL9P` | `A0BBD388-0265-45B2-A8DA-2B2713CB8E20`, index 14 |
| Client | `f3449f28-bf6d-44e1-9041-d376dcfae087` | `KVP-P10-WPF-05` | `83DA4E99-0737-40EE-82A6-44F0DCBE4F7F`, index 10 |

Chaque essai relit ID, état Running, Secure Boot actif, nombre de NIC attendu
et type Private de chaque switch. Le wire commun existant est le switch
`f0e42b40-096d-4807-aa63-e3dc077f5a96`. Transport : `198.18.20.1` ↔
`198.18.20.4`. Aucun paramètre Hyper-V, switch, adresse wire ou NAT n'est créé.
Les deux prévols invités précèdent la création des nouveaux fichiers/règles.
Pas de processus OpenVPN/port UDP occupé, route par défaut, tunnel préexistant
ou forwarding ; TAP déconnectés et pare-feu actifs.

Checkpoints existants `KVP-OPENVPN-PRETUNNEL-20261106`, relus et conservés :
serveur `90cdfe00-15ff-4113-8615-d5c66b6ace3b`,
WPF `7d15dee1-446c-4d1e-9fd6-4eea5ba3e05d`. Aucune restauration ni reboot.
Leur restaurabilité n'est pas requalifiée par ce chantier. Sauvegardes externes
et récupération BitLocker : **non vérifiées**. WPF rapporte par CIM
`ConversionStatus=1`, `ProtectionStatus=0`. Sur Server, namespace BitLocker
absent (`0x8004100e`), cmdlet et `manage-bde.exe` indisponibles : état inconnu,
aucune installation ni modification de protection pour le découvrir.

Retour principal : SIGTERM via le canal détenu, contrôle du Job, retrait des
deux règles temporaires après vérification de leurs filtres exacts, absence
d'adresse TUN, restitution du DHCP IPv4/IPv6 du TAP au mode initial, retrait
des seuls nouveaux fichiers de clés/profils. Comparaison des ensembles
adaptateurs, adresses, routes, interfaces IP, champs collectés de pare-feu et
services OpenVPN/Kermaria. Aucune suppression de route par approximation.
Un échec d'ownership/nettoyage reste un échec explicite ; aucune restauration
de checkpoint n'est automatique en présence de travail concurrent possible.

## Identités et secrets

Deux feuilles RSA 3072/SHA-256 auto-signées sont créées par CNG/.NET, chacune
avec EKU distinct et validité deux heures, sans import magasin ni CA Kermaria.
Les clés TLS restent dans leur invité. Un nouvel émetteur fixture Ed25519
est généré par `ring` dans le serveur DEV et signe les deux documents ; seule
son ancre publique et les documents/signatures quittent cet invité.
L'émetteur fixture est indépendant des deux clés TLS et de toute PKI produit.
Il n'est pas une autorité Kermaria de production.

Fichiers privés sous un nouveau répertoire LocalAppData dont les ACL existantes
sont contrôlées (compte DEV, SYSTEM, Administrateurs). Aucun ACL/GPO/
ExecutionPolicy n'est modifié. Les exports de preuve ne contiennent ni clé,
mot de passe management, credential, profil avec clé intégrée, ni journal brut.
Des répertoires témoins, exécutables de banc, logs locaux et marqueurs de nonce
peuvent rester dans les invités ; les fichiers secrets du nouveau banc sont
retirés après arrêt confirmé. Suppression de fichier et effacement de buffers
ne prouvent pas une purge forensique ou de toutes les copies mémoire .NET.

L'écart d'horloge WPF mesuré est voisin de trois secondes. Le banc refuse un
écart supérieur à cinq secondes ; l'émetteur date l'émission cinq secondes
avant son présent, et borne le positif à 80 secondes après ce présent
(durée signée totale 85 secondes). Rust conserve sa vérification stricte
`issued <= now < expires` et le plafond de 90 secondes. Aucune horloge réglée.

## Essais et chronologie

Les JSON locaux dans `evidence/windows-rust-tunnel-20261106/` conservent les
tentatives infructueuses et le retour ciblé ; un code PowerShell zéro ne vaut
jamais succès du tunnel. Le vérificateur hors ligne ne relance aucun VPN et
ne prétend pas authentifier indépendamment l'origine des snapshots OS.

- `01`, signature altérée : refus Rust sur les deux VM avant lancement du
  backend ; aucun tunnel, baselines retrouvés et nouvelles clés retirées.
- `02`, positif initial : serveur HOLD libéré, WPF refuse avant cette étape,
  aucun trafic prouvé. Le décalage mesuré ensuite explique une fenêtre
  `issued` trop récente pour WPF ; pas de tolérance ajoutée au vérificateur.
- `03` : HOLD libéré par Rust des deux côtés, arrêt avant trafic ; les GUID
  de profil étaient en minuscules. La source primaire OpenVPN compare ces
  GUID avec `strcmp` ; modèle corrigé en majuscules et test de régression.
- `04` : TAP ouverts, aucune preuve TLS/ICMP. Les logs Windows contiennent
  un diagnostic localisé non ASCII ; le lecteur historique était ASCII strict.
  Le nouveau lecteur de logs accepte UTF-8/ACP avec remplacement, limite de
  4 Kio et délai absolu, sans exporter le texte. Les trames de contrôle et
  identités conservent leur décodage strict. Le serveur conserve une adresse
  DHCP de banc après arrêt forcé ; le nettoyage automatique refuse ce résidu.
  WPF retourne au baseline et refuse le vrai rejeu du grant consommé.
- Retour `04` : le hash du baseline de `03` correspond exactement au prévol
  `04`. Une primitive ciblée vérifie VM Private, checkpoint, TAP GUID/index,
  absence de processus/règles, adresse exacte `/30` d'origine DHCP, puis retire
  seulement `10.253.125.1` du TAP 14. Aucun nettoyage historique ni suppression
  de route. Les nouvelles clés serveur sont retirées ; baseline complet
  identique, zéro backend et Secure Boot actif sont observés à nouveau.

- `05` : TLS 1.3/AES-256-GCM et initialisation dans les logs natifs, ICMP
  **3/3 dans les deux sens**, trois routes de sous-réseau/TUN exactes par VM,
  arbre OpenVPN lié au contrôleur. Les contrôleurs retournent encore
  `InvalidData` au stop : `WriteLine` Windows envoie CRLF. Le lecteur Rust
  acceptait seulement LF. Baselines restaurés et vrai rejeu refusé.
- `06` : le même cycle réel TLS/TUN/ICMP **3/3 chaque sens**, arrêt demandé
  accepté avec CRLF, codes contrôleurs **0 des deux côtés**, vrai rejeu
  du même document/signature refusé `AlreadyExists`, baselines identiques,
  zéro backend et nouvelles clés retirées.
- `07`, version Rust finale : TLS/TUN/ICMP **3/3 chaque sens** également,
  puis délai de qualification de **30 secondes** atteint, code `TimedOut`.
  Aucun marqueur `signed_lease_expired` : **ce n'est pas la preuve de
  l'expiration du grant de 40 secondes**. Les deux baselines sont restaurés.
  Le marqueur combinant état management `SUCCESS`, TLS et AES ne s'est pas
  produit, bien que les snapshots OS et logs natifs prouvent le trafic.
  Cette corrélation Rust reste à diagnostiquer ; aucune donnée absente
  n'est remplacée par une connexion produit.

Le cas `08` utilise le même binaire avec un bail de **15 secondes signées**
(émission antidatée de cinq secondes, expiration dix secondes après émission
effective). Il isole le contrôle du bail avant le délai de qualification de
30 secondes. Les deux contrôleurs s'arrêtent avec `TimedOut`, les deux
baselines sont restaurés, zéro OpenVPN et nouvelles clés retirées. La collecte
post-expiration observe zéro réponse ICMP : elle ne remplace pas le positif.
Le contrôle management est lui-même borné par l'échéance signée ; son timeout
peut donc précéder le contrôle suivant de la boucle. Le marqueur explicite
`signed_lease_expired=true` n'a pas été émis et n'est pas revendiqué.

La lecture distincte des timestamps de fin **dans les logs natifs** est dans
`expiry-runtime-timing-08.json` : expiration signée epoch `1793962822`,
SIGTERM serveur epoch `1793962822`, SIGTERM WPF epoch `1793962821`.
Les durées processus observées sont neuf et sept secondes respectivement,
donc inférieures au délai de qualification de 30 secondes. Ceci prouve la
borne d'arrêt du bail court à la précision d'une seconde du log natif ; cela
n'atteste ni une classification d'expiration explicite par Rust ni un arrêt
temps réel indépendant de l'OS. Les mêmes binaires sont utilisés pour `07/08`.

Validation locale finale : **76 tests Windows réussis, deux opt-in ignorés**,
`cargo fmt -- --check`, Clippy tous targets/features avec `-D warnings`, et
parseurs des deux scripts PowerShell sans erreur. Les nouveaux groupes
exercent signature/ancre indépendante, altération, champs ambigus/hors scope,
bornes temporelles, modèle exact, GUID majuscules, textes localisés bornés,
fins de ligne LF/CRLF et refus de données de contrôle inattendues. Les tests
unitaires/OS sur hôte et doubles ne constituent pas les preuves TLS/ICMP VM.

## Reproduction contrôlée

Chaîne préexistante Rust Windows GNU et LLVM-MinGW, PATH de processus seulement :

```powershell
$env:PATH = 'C:\Users\zhounsah\.cargo\bin;C:\Users\zhounsah\AppData\Local\Temp\kermaria-llvm-mingw\llvm-mingw-20261020-ucrt-x86_64\bin;' + $env:PATH
$env:RUSTFLAGS = '-C link-self-contained=yes'
$env:CARGO_PROFILE_RELEASE_STRIP = 'symbols'
cargo build --manifest-path crates/kvp-openvpn/Cargo.toml --locked --offline `
  --release --features lab-probe --bin kvp-openvpn-windows-tunnel-lab `
  --bin kvp-openvpn-tunnel-grant-lab
# Les PSCredential sont déjà chargés en mémoire ; jamais de secret littéral.
& crates/kvp-openvpn/windows/Invoke-RustTunnelLab.ps1 -Scope LAB_ONLY `
  -WpfCredential $wpfCredential -ServerCredential $serverCredential `
  -BinaryDirectory crates/kvp-openvpn/target/release -RunId nouvel-id-unique `
  -SourceRevision $sourceRevision `
  -Scenario Positive
```

Scénarios disponibles : `Positive`, `BadSignature`, `Replay` (nonce pré-réservé,
distinct du vrai rejeu après consommation tenté automatiquement au teardown),
`LeaseExpiry` (durée signée 15 secondes ; `07` est l'ancien essai de 40 secondes).
Un nouvel identifiant est obligatoire,
aucun répertoire existant écrasé. Aucun re-run automatique après refus.
La primitive résiduelle est volontairement limitée à l'essai `04` documenté.

## Limites produit

Admission générale OpenVPN, `client_auth::Authority`, moteur, SCM, API et
autorisation provider restent fermés. Il manque une autorité Kermaria
indépendante, la liaison à un principal/organisation réels, révocation,
réservation globale atomique des interfaces/routes/ports, contrôle des ACL
produit, politiques L3/DNS et récupération de service après crash.

Le nom invité et les champs VM signés sont des gardes de banc ; Rust ne
dispose pas d'une attestation Hyper-V. L'opérateur et les administrateurs des
VM/hôte sont de confiance. Le compte privilégié adverse, les mappings ou
remplacements antérieurs aux handles, et la modification hostile du journal
de nonce ou de l'ancre sont hors garantie. Pas de qualification multi-utilisateur,
d'endurance, de crash actif, de perte réseau, de Wintun/DCO ou de déploiement
produit. Le Job contrôle l'arbre processus ; un arrêt forcé n'atteste pas le
nettoyage des réglages OS, comme l'essai `04` le démontre.

Le marqueur Rust de qualification combinée n'a pas été observé dans cette
campagne ; le contrôleur coupe donc au bout de 30 secondes s'il n'est pas
arrêté auparavant. Ce défaut conservateur interdit une qualification de
superviseur durable et une promotion produit. Les durées longues, reprise
et reconnexion ne sont pas qualifiées par les positifs courts acquis.

OpenVPN Community 2.7.8-I002 et ses dépendances installés restent externes,
épinglés à la version déjà qualifiée ; aucun binaire tiers redistribué.
Pas de nouveau driver, installation MSI, test signing, désactivation Secure
Boot, changement HOME.BZH/production/global hyperviseur, module WPF Restricted
ou nettoyage historiquement refusé. Phase 10E reste suspendue.

Sources primaires : [management OpenVPN](https://openvpn.net/community-docs/management-interface/),
[manuel 2.7](https://openvpn.net/community-docs/community-articles/openvpn-2-7-manual/),
[résolution GUID sensible à la casse dans tun.c](https://github.com/OpenVPN/openvpn/blob/v2.7.0/src/openvpn/tun.c).
