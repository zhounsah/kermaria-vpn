# Supervision Rust Windows Community HOLD — 6 novembre 2026

**Livré : premier lancement Windows du vrai Community par Rust, canal management
avec mot de passe, HOLD conservé et arrêt natif vérifié. NO-GO tunnel/produit.**

Base exacte : `95bbb250a24254e23ec15113f65fdd810e621dbb`.
Branche : `codex/s12-openvpn-windows-rust`.
Worktree distinct :
`C:\Users\zhounsah\AppData\Local\KermariaVPN\BuildRuns\s12-openvpn-windows-rust\source`.
Modifications exclusivement `crates/kvp-openvpn/**`. Le pilote et les documents
partagés `docs/ETAT_IMPLEMENTATION.md` / `backlog/LOTS_CODEX.md` ne sont pas modifiés.
Ce document constitue l'état d'implémentation dans ce périmètre.

## Chemin exécuté

`windows_community_held::run`, derrière `lab-probe`, exige l'opt-in `LAB_ONLY`
et le nom natif de l'invité DEV serveur `WIN-A23GHFAEL9P`. Ce nom évite un
accident de cible ; il ne constitue pas une identité produit ni une attestation
Hyper-V. Le banc opérateur vérifie séparément VM ID, hôte, réseau et Secure Boot.
Aucun chemin EXE, profil, argument OpenVPN ou commande management libre n'est accepté.

1. Le prévol `prepare_community_held` vérifie l'EXE fixé
   `C:\Program Files\OpenVPN\bin\openvpn.exe`, SHA-256 exact, PE AMD64 et
   Authenticode cache local (statut zéro uniquement). Ses handles d'image et
   d'ancêtres, son listener loopback exclusif et son Job sont consommés par
   le chemin privé, après les contrôles complémentaires ci-dessous.
2. Les quatre DLL non système importées du payload sont ouvertes sans partage
   écriture/suppression, épinglées par SHA-256 et contrôlées Authenticode avec
   la même politique cache/révocation. Aucun repli en cas d'erreur de confiance.
   Les pins publics figurent dans `windows_community_held.rs`. Le répertoire
   applicatif refuse `.local`, manifestes externes et DLL étrangères à la liste
   connue ; il est borné à 128 entrées. Les DLL PLAP/messages de service déjà
   livrées par le MSI ne sont pas des dépendances autorisées du processus lancé.
3. Création suspendue par `CreateProcessW`, `STARTUPINFOEXW`, attribut Job list
   et politique `NO_REMOTE`, `NO_LOW_LABEL`, `PREFER_SYSTEM32`. Pas de repli
   vers `AssignProcessToJobObject` après création. Job sans nom, non héritable,
   kill-on-close, sans breakaway. L'appartenance est relue avant `ResumeThread`.
4. EXE absolu, pas de shell, `bInheritHandles=FALSE`, environnement Unicode
   reconstruit (PATH System32, SystemRoot OS, `OPENSSL_CONF=NUL`), cwd System32.
   Aucun service éditeur, driver, script, plugin, variable utilisateur ou profil
   n'est utilisé comme chemin de contrôle.
5. Un secret management aléatoire de 256 bits est produit par `ring::SystemRandom`.
   Nouveau répertoire au nom aléatoire avec DACL protégée appliquée lors de
   `CreateDirectoryW` : SYSTEM et OWNER RIGHTS uniquement. Fichier créé
   exclusivement, gardé sans partage écriture/suppression ; ancêtres conservés
   sans partage suppression. Le secret n'est ni dans argv, ni dans Git, ni
   journalisé. Seul le chemin opaque du fichier est transmis au backend.
6. Le processus détenu est lié à son PID, heure de création et image Win32.
   Avant tout envoi du secret, la connexion TCP détenue doit correspondre à
   une unique ligne ESTABLISHED du PID enfant vivant. Deux snapshots de modules
   (avant secret puis après HOLD) refusent tout module hors de l'image, des
   quatre DLL épinglées et du System32 retourné par l'OS.
7. Lecture exacte du prompt `ENTER PASSWORD:` **sans fin de ligne**, envoi du
   secret et exigence de `SUCCESS: password is correct`. Fichier et répertoire
   du secret sont retirés immédiatement après lecture par Community. Puis
   événement HOLD réel, commandes fixes `pid` et `hold`, réponses exactes liées
   à l'enfant et `hold=1`. Nouvelle corrélation TCP/processus avant et après.
8. La seule configuration est `dev null`, TLS client, empreinte publique nulle,
   `pull`, demande d'authentification via management, `route-noexec`,
   `ifconfig-noexec`, `disable-dco`, management-client/hold sur loopback.
   **Aucun `remote`, certificat, clé VPN, TUN/TAP actif ou `hold release`.**
9. Fermeture socket puis `TerminateJobObject`, attente du handle processus et
   observation de zéro processus actif dans le Job. Drop réalise aussi l'arrêt
   en unwind. Une erreur de fermeture ne peut pas devenir un succès de session.
   Les handles image/DLL restent détenus jusqu'après cette fermeture.

Le budget de préparation et management est une échéance monotone commune de
10 secondes, non renouvelée par chaque DLL ou octet. Les appels synchrones
fichiers/CNG/WinTrust restent coopératifs et non annulables. Le scénario
`deadline` maintient HOLD une seconde supplémentaire avant l'arrêt ; les
barrières d'injection `owner-wait` / `backend-exit` sont bornées à 30 secondes.
L'arrêt vérifie l'enfant puis le Job avec des bornes de trois secondes chacun.

## Qualification des dépendances

Les imports ont été relus avec `llvm-readobj --coff-imports` sur une copie des
**octets réels installés dans la VM**, conservée dans `target/` ignoré. L'EXE
importe `libssl-3-x64`, `libcrypto-3-x64`, `libpkcs11-helper-1`, `vcruntime140`
et des DLL/API sets Windows. La fermeture transitive des quatre DLL revient
à ce même ensemble et aux bibliothèques Windows : Kernel32, Advapi32, Crypt32,
User32, Ws2_32 et API sets CRT. L'EXE ajoute notamment Iphlpapi, Setupapi,
Fwpuclnt et Ncrypt. Les snapshots de modules qualifient en plus les images
réellement chargées avant l'authentification et après HOLD.

Les pins sont ceux du MSI Community **2.7.8-I002** déjà qualifié, pas un
manifeste produit autoactualisable. Le système Windows installé est l'ancre
OS de ce banc ; aucune garantie contre un administrateur, un processus du
même compte compromis, un système altéré ou une injection privilégiée.
La maintenance/version future des bibliothèques devra requalifier les pins.
Ce chemin fixe n'implémente pas un résolveur générique de DLL ni de plugins.

## Essais Windows réellement exécutés

Hôte distant unique : `KERMARIA-SRV-01.home.bzh`.
VM unique : `KVP-P10-SERVER`, ID `c31f4734-7a60-4851-8925-a4c70175a0e1`.
Les deux cartes VM sont sur des vSwitch Private existants ; aucun réseau,
checkpoint ou réglage hyperviseur n'est modifié. Secure Boot est resté actif.
L'invité n'avait aucun processus OpenVPN ni route par défaut avant chaque essai.

Checkpoint existant vérifié : `KVP-OPENVPN-PRETUNNEL-20261106`,
ID `90cdfe00-15ff-4113-8615-d5c66b6ace3b` ; pas de nouvelle restauration exécutée
ici. Aucun inventaire de sauvegardes externes ni qualification de leur restauration.
La cmdlet BitLocker puis le fournisseur CIM `Win32_EncryptableVolume` sont
indisponibles dans cet invité : **état BitLocker non prouvé**. Aucun changement
de démarrage, pilote, chiffrement, PKI, service, route, DNS ou pare-feu n'est
réalisé dans cette tranche. L'autorisation DEV élargie n'a pas servi à affaiblir
les protections ou à ouvrir prématurément un tunnel.

Probe final Release, compilé avec `lab-probe` **sans `test-backend`** :
`D3D38F3931BC84949CE09583582BE4E7F21245A872E80D8B123C84894400A5D7`.

| Scénario | Observation native | Verdict du banc |
| --- | --- | --- |
| `observe` | Mot de passe accepté, HOLD, PID exact, `hold=1`, arrêt observé | PASS |
| `wrong-password` | Deux nouveaux prompts puis EOF après trois mauvaises réponses ; aucun HOLD déclaré | PASS refus réel |
| `deadline` | HOLD conservé pendant le délai, puis arrêt borné | PASS |
| `backend-exit` | Backend détenu tué après la barrière HOLD, Rust détecte `BrokenPipe` et ferme | PASS dégradé, code probe 1 attendu |
| `owner-wait` | Superviseur tué après HOLD ; l'enfant disparaît par kill-on-close du Job | PASS dégradé, code probe non nul attendu |

Pour chacun : baseline interfaces/index/états, adresses, routes, activation des
profils pare-feu et état/startup des deux services éditeur identique après le
test ; zéro processus OpenVPN et zéro nouveau répertoire de secret.
Les cinq JSON sont dans [le répertoire de preuves](evidence/windows-community-held-20261106/README.md).
Leurs `ObservedUtc` proviennent de l'horloge invitée ; il ne s'agit pas d'un
horodatage externe de confiance. Le banc conserve ses propres exécutables
sans secret dans de nouveaux répertoires dédiés de l'invité. Aucune suppression
historique de staging n'a été reprise.

Les essais locaux sur RDC-07 restent distincts :

| Vérification | Résultat | Portée |
| --- | --- | --- |
| `cargo test --all-features` | 68 PASS, 2 opt-in ignorés | Inclut parseurs/fixtures, sockets et fichiers Windows, faux backend existant |
| `cargo test` | 33 PASS, 2 opt-in ignorés | Contrats Windows et parseurs sans chemin LAB actif |
| `cargo clippy --all-targets --all-features -- -D warnings` | PASS | Analyse statique Windows |
| `cargo fmt -- --check` | PASS | Format |
| `cargo +1.88.0 check --all-targets --all-features` | PASS | MSRV déclaré, compilation de contrôle sans exécution 1.88 |
| Build Release `--features lab-probe` | PASS | Binaire réellement transféré et exécuté sur DEV |

Les nouveaux tests ordinaires vérifient le prompt sans CRLF, les bornes,
troncatures et octets de contrôle, le timeout d'un pair silencieux, les pins,
les refus d'opt-in/cible/CLI et la DACL effectivement relue via Advapi32.
L'unwind retire le secret et son répertoire. Les dix tests Job existants avec
faux backend ne sont pas présentés comme preuve Community ; les cinq essais
DEV du tableau précédent constituent la preuve Community distincte.

## Échecs intermédiaires et corrections

- Transfert du probe Debug : limite WinRM de taille d'objet dépassée avant
  exécution. Passage à une compilation Release optimisée sans symboles ; aucun
  quota ou réglage WinRM n'a été modifié.
- Premier essai Community : timeout après connexion management car le prompt
  sans CRLF était lu comme une ligne. Correction vers sa longueur exacte.
  L'enfant avait été arrêté et la baseline restaurée lors de cet échec.
- Premier négatif mot de passe : attente erronée de `ERROR: bad password`.
  Le code Community masque ce message tant que l'authentification n'est pas
  validée. Le test final exige les deux prompts suivants et l'EOF au troisième
  échec. Le timeout intermédiaire n'est pas compté comme un rejet démontré.

## Reproduction et limites

Après vérification du même périmètre DEV, avec un `PSCredential` préexistant
chargé en mémoire et conservé hors Git :

```powershell
$env:PATH = 'C:\Users\zhounsah\.cargo\bin;C:\Users\zhounsah\AppData\Local\Temp\kermaria-llvm-mingw\llvm-mingw-20261020-ucrt-x86_64\bin;' + $env:PATH
$env:RUSTFLAGS = '-C link-self-contained=yes'
$env:CARGO_PROFILE_RELEASE_STRIP = 'symbols'
cargo build --manifest-path crates/kvp-openvpn/Cargo.toml --locked --offline `
  --release --features lab-probe --bin kvp-openvpn-windows-community-held
# Identifiant neuf obligatoire ; aucune ressource existante écrasée.
& crates/kvp-openvpn/windows/Invoke-RustCommunityHeldLab.ps1 `
  -Scope LAB_ONLY -ServerCredential $credential `
  -ProbePath crates/kvp-openvpn/target/release/kvp-openvpn-windows-community-held.exe `
  -RunId nouvelle-recette -Scenario observe
```

- Ce canal combine authentification du contrôleur par mot de passe et
  corrélation OS du backend détenu. Ce n'est pas une authentification mutuelle
  cryptographique du transport TCP. La table TCP seule n'autorise toujours rien.
  Menaces même compte/administrateur hostile et interception privilégiée hors
  garantie ; aucune garantie de sécurité multi-utilisateur produit n'en découle.
- Une mort brutale avant la suppression précoce du fichier de mot de passe
  peut laisser son répertoire privé sur disque. Le Job n'a alors aucun canal
  réutilisable après la mort de l'enfant ; chaque lancement génère un secret
  neuf. Ce crash préauthentification n'est pas qualifié comme nettoyage du
  matériel. L'essai de mort propriétaire a lieu après suppression du secret.
- Les modes de panne n'autorisent aucune commande libre. L'arrêt est forcé,
  sans drainage gracieux qualifié. Aucun watchdog de service indépendant.
- L'API produit `supervise_backend`, le prévol générique `supervise`, l'autorité
  `client_auth::Authority`, le moteur, SCM et les API publiques restent fermés.
  La consommation du prévol est privée au chemin fixe LAB ; aucun EXE signé
  non-Community ne devient lançable par cette entrée.
- **Reste à développer pour la priorité tunnel moteur** : adaptation Windows
  d'une autorité/politique signées indépendante, droits et révocation, propriété
  exclusive native du périphérique/ports/routes/DNS, libération HOLD conditionnée
  à cette admission, corrélation moteur et trafic sous TLS. Ni ce HOLD ni le
  tunnel opérateur PowerShell antérieur ne prouvent `Connected` Kermaria.
- Aucun changement HOME.BZH/production/global hyperviseur, aucune PKI produit,
  aucun test signing, aucun appel du module WPF refusé Restricted, aucune
  reprise du nettoyage refusé. Phase 10E suspendue.

Sources primaires : [management OpenVPN](https://openvpn.net/community-docs/management-interface/),
[manage.c](https://github.com/OpenVPN/openvpn/blob/v2.7.0/src/openvpn/manage.c)
(prompt, filtre préauthentification, nombre de tentatives),
[attributs de création Windows](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-updateprocthreadattribute).
