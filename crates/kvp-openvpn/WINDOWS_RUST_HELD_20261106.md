# Sprint 12.5 — frontière Rust Windows avant lancement Community

> **Suite native du 6 novembre 2026 :** le chemin distinct `lab-probe`
> `windows_community_held` consomme désormais ce prévol après qualification
> des DLL et du canal management, crée le vrai Community sous Job atomique,
> observe HOLD authentifié puis vérifie sa fermeture sur la VM DEV serveur.
> Le prévol générique et l’entrée produit restent fermés. Voir le
> [contrat natif, les cinq scénarios et les limites](WINDOWS_RUST_COMMUNITY_HELD_20261106.md).
> Le reste du présent document décrit la mission antérieure, sans mutation VM.

État du 6 novembre 2026. Base exacte :
`fd205109207e9aea9b83d22fa309e81618de1c8a`, pilote propre vérifié avant création.
Branche : `codex/s12-openvpn-windows-rust-held`.
Worktree distinct :
`C:\Users\zhounsah\AppData\Local\KermariaVPN\BuildRuns\s12-openvpn-windows-rust-held\source`.
Toutes les modifications suivies sont limitées à `crates/kvp-openvpn/**`.
Ce rapport tient lieu de mise à jour d'état pour cette mission : les documents
globaux `backlog/LOTS_CODEX.md` et `docs/ETAT_IMPLEMENTATION.md` sont hors de
son périmètre d'écriture explicite.

## Résultat livré

**Incrément de sécurité compilé et testé sur Windows ; lancement réel Community
et management HOLD sous Rust Windows : NO-GO, non exécutés.**

Le Community signé décrit dans [le banc Windows natif](WINDOWS_NATIVE_LAB_20261106.md)
est installé dans les deux VM DEV. La mission actuelle interdit toute mutation
des VM. Aucun accès invité, transfert, installation ni exécution distante n'a
été tenté. Sur RDC-07, le chemin standard
`C:\Program Files\OpenVPN\bin\openvpn.exe` n'existe pas. Cette lecture ne
prétend pas inventorier exhaustivement tous les disques ni toutes les
installations possibles de l'hôte.

Indépendamment de cette disponibilité, le code ne dispose pas d'un canal
management authentifié ni d'une fermeture qualifiée des dépendances de
l'EXE. Le critère d'arrêt reste donc **avant CreateProcessW**, même pour une
image dont le pin et Authenticode seraient acceptés. Aucun processus réel
OpenVPN, événement HOLD réel, TUN, TLS, trafic ou état produit Connected
n'est acquis par cet incrément.

## Chemin concret ajouté

`windows_preflight::prepare_community_held` accepte uniquement l'opt-in exact
`LAB_ONLY`, un chemin local conventionnel nommé `openvpn.exe`, un SHA-256
attendu et un budget non nul d'au plus dix secondes. Il n'accepte ni profil,
ni commande management, ni argument OpenVPN libre.

1. `windows_image::PinnedFile` ouvre les ancêtres depuis la racine, chacun
   sans suivre son éventuel reparse point final, puis vérifie les attributs
   **du handle ouvert** avant d'ouvrir le composant suivant. Les handles de
   répertoires restent détenus avec `READ_ATTRIBUTES | LIST_DIRECTORY` et
   partage lecture/écriture, sans partage suppression. Les écritures ordinaires
   des autres fichiers du répertoire restent possibles. La feuille est ouverte
   en lecture avec partage lecture uniquement, sans partage écriture/suppression.
   Le prévol historique `prepare` utilise aussi cette primitive pour EXE/config.
2. Refus des chemins relatifs, UNC, device/verbatim, ADS, traversées, composants
   `.` même normalisés par `Path`, points/espaces finaux et noms DOS réservés.
   Chemin borné à 4 096 unités UTF-16 et 64 ancêtres. Fichiers réguliers non
   vides et taille EXE maximale de 128 Mio, lecture bornée avant allocation.
3. SHA-256 via Windows CNG, comparé au pin de l'opérateur sur les octets du
   handle conservé. Validation minimale des entêtes PE32+/AMD64/exécutable
   non-DLL, sans charger l'image ni analyser ses imports transitifs.
4. `WinVerifyTrust` reçoit le même handle et le chemin conservé. Mode sans UI,
   politique Authenticode embarquée, vérification de révocation demandée,
   chaîne hors racine et `CACHE_ONLY_URL_RETRIEVAL`. Seul le statut **zéro**
   est accepté. Signature absente, cache insuffisant ou autre erreur refuse
   le diagnostic positif ; aucun repli sans révocation. L'état WinTrust est
   fermé même après un VERIFY négatif ; une erreur de fermeture est un échec.
5. Réservation du même `KillJob` privé, non héritable, kill-on-close sans
   breakaway, et du listener IPv4 loopback exclusif existant. Le Job reste
   **vide** ; aucune connexion entrante n'est acceptée ou authentifiée.
6. Retour d'un `BlockedPreflight` avec une observation d'image typée et les
   **trois blocages inchangés** : confiance EXE/dépendances, authentification
   management, lancement contenu atomique non qualifié pour Community.
   `supervise(self)` ferme les réservations puis retourne toujours Unsupported,
   y compris avec toutes les features.

Le nom de fichier et une signature acceptée ne prouvent pas à eux seuls qu'il
s'agit de Community ou de l'éditeur attendu. Le pin demeure une entrée de
l'opérateur, sans ancre produit indépendante. L'observation typée décrit
seulement pin/architecture/politique Authenticode ; aucun état Ready n'est émis.

Le budget est une échéance absolue de **préparation**, jamais renouvelée par
chaque fichier ou contrôle. Les appels synchrones fichiers/CNG/WinTrust ne
sont pas annulables : un appel OS bloqué peut dépasser ce budget avant que
le refus soit rendu. Ce n'est pas un watchdog indépendant ni une borne temps
réel stricte. Aucun enfant ne peut rester actif dans ce chemin.

## Outil reproductible livré

Le binaire optionnel `kvp-openvpn-windows-held-preflight`, feature `lab-probe`,
exécute le prévol Rust sans module PowerShell. Exemple **non exécuté sur DEV
dans cette mission**, à utiliser seulement après revue dans un périmètre autorisé :

```powershell
cargo run --locked --offline --manifest-path crates/kvp-openvpn/Cargo.toml `
  --features lab-probe --bin kvp-openvpn-windows-held-preflight -- `
  LAB_ONLY 'C:\Program Files\OpenVPN\bin\openvpn.exe' '<SHA256_EXE_VERIFIE>'
```

Le dernier argument doit être le SHA-256 public effectivement vérifié,
64 caractères hexadécimaux. Aucun secret ni profil ne doit être passé.
Sortie si tous les contrôles d'image passent :

```text
LAB_ONLY image_pin=matched pe=amd64 authenticode=cached_policy_accepted launch=blocked management=unauthenticated hold=unobserved connected=unavailable
```

Le code de sortie est **2**, signifiant diagnostic réalisé et lancement bloqué,
jamais succès VPN. Une entrée invalide ou un contrôle indisponible rend code 1
avec seulement la classe d'erreur, sans chemin, hash, argument ou diagnostic
OS brut. L'outil n'a pas été exécuté sur un vrai Community Windows ici.

## Vérifications effectivement exécutées

RDC-07, Windows natif, `rustc 1.99.1`, cible `x86_64-pc-windows-gnu`.
LLVM-MinGW préexistant utilisé dans le PATH du processus ; aucun changement
global de PATH, politique Windows ou outillage installé.

```powershell
$env:PATH = 'C:\Users\zhounsah\.cargo\bin;C:\Users\zhounsah\AppData\Local\Temp\kermaria-llvm-mingw\llvm-mingw-20261020-ucrt-x86_64\bin;' + $env:PATH
$env:RUSTFLAGS = '-C link-self-contained=yes'
cargo fmt --manifest-path crates/kvp-openvpn/Cargo.toml -- --check
cargo clippy --manifest-path crates/kvp-openvpn/Cargo.toml --locked --offline `
  --all-targets --all-features -- -D warnings
cargo test --manifest-path crates/kvp-openvpn/Cargo.toml --locked --offline
cargo test --manifest-path crates/kvp-openvpn/Cargo.toml --locked --offline --all-features
cargo +1.88.0 check --manifest-path crates/kvp-openvpn/Cargo.toml --locked --offline `
  --all-targets --all-features

$env:KVP_OPENVPN_IMAGE_LAB = 'LAB_ONLY'
$env:KVP_OPENVPN_SIGNED_IMAGE = 'C:\Program Files\Git\cmd\git.exe'
cargo test --manifest-path crates/kvp-openvpn/Cargo.toml --locked --offline `
  --lib native_cached_signed_image_policy -- --ignored --nocapture
cargo test --manifest-path crates/kvp-openvpn/Cargo.toml --locked --offline `
  --lib native_signed_noncommunity_image_remains_launch_blocked -- --ignored --nocapture
```

| Contrôle | Résultat final | Nature de la preuve |
|---|---|---|
| fmt | code 0 | Format Rust |
| Clippy tous targets/features, warnings interdits | code 0 | Analyse statique |
| Rust minimal déclaré 1.88.0, check tous targets/features | code 0 | Compilation de contrôle uniquement, sans link ni exécution sous 1.88 |
| Tests sans feature | 33 PASS, 2 opt-in ignorés | API Windows + fichiers inertes + décodeurs/fixtures |
| Tests toutes features | 61 PASS, 2 opt-in ignorés | Ajoute processus/sockets Windows sur faux backend et CLI |
| WinTrust opt-in, EXE Git existant | 1 PASS, statut `0x00000000` | Vrai fournisseur Authenticode Windows, aucun EXE vérifié exécuté |
| Prévol opt-in d'une copie signée non-Community | 1 PASS, toujours Unsupported | Vraies API OS, EXE Git copié/renommé en fixture locale, jamais lancé |

Les neuf tests d'intégration `windows_preflight` couvrent notamment les
handles empêchant écriture/suppression/renommage, le handle DELETE préexistant
sur un parent, les écritures voisines autorisées, la libération après Drop et
unwind, les tailles/hash/configurations/chemins invalides, le refus d'un
fichier `abc` nommé `openvpn.exe` et les budgets expirés. Le décodeur PE est
testé sur des octets **synthétiques**, jamais présentés comme une image réelle.
Le test WinTrust ordinaire rejette l'EXE de test Rust réellement non signé.
Le test CLI lance seulement le diagnostic et vérifie quatre entrées invalides
et l'absence de leur reproduction dans sa sortie.

Le test opt-in de copie signée vérifie qu'un EXE signé d'un **autre produit**,
dont le pin et les entêtes passent, reste bloqué par `supervise`. Cette fixture
ne constitue pas un substitut d'OpenVPN. Sa copie et son répertoire dédiés
sont supprimés par noms exacts avec vérification dans le test ; aucun binaire
tiers n'est incorporé dans Git.

Les dix tests `windows_job` existants ont aussi été réexécutés : appartenance
atomique via `PROC_THREAD_ATTRIBUTE_JOB_LIST`, enfant suspendu, arbre en
exécution, mort forcée du propriétaire, dernier CloseHandle, unwind et erreurs
OS d'attribut/création. Ils utilisent exclusivement le **faux backend Cargo**.
Cette campagne ne transfère pas cette qualification à l'EXE Community.
Les tests `windows_lab` exercent HOLD/délais sur faux backend, sans nouvelle
authentification du canal ; les lectures TCP restent consultatives.

## Échecs intermédiaires conservés et corrections

- Le premier link échouait avec `cannot find -lwintrust`. L'ajout du répertoire
  complet de libs LLVM-MinGW a ensuite mêlé son UCRT au CRT Rust et échoué
  sur `__set_app_type` et d'autres symboles. La version finale utilise
  `raw-dylib` pour générer uniquement l'import WinTrust avec rustc. Le PATH
  préexistant et `link-self-contained=yes` suffisent, sans installer de SDK.
- Le premier test du handle DELETE parent échouait : `READ_ATTRIBUTES` seul
  n'activait pas le contrôle de partage nécessaire. L'accès final inclut
  `LIST_DIRECTORY` ; le même test passe désormais. Aucun contrôle n'a été retiré.
- La première vérification opt-in, sur
  `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, a rendu
  `0x800b0100` et le test positif a **échoué**. La politique embarquée ne
  l'acceptait pas. Aucun fallback catalogue ni modification du magasin n'a
  été ajouté. Le candidat Git, déjà signé Authenticode embarqué sur l'hôte,
  donne ensuite zéro. Ce n'est pas un refus d'exécution reformulé : les deux
  appels lisent des images et n'exécutent aucun de ces programmes.

## Limites et prochain critère de lancement

- Fermeture des imports/DLL, origine et maintenance des dépendances, politique
  explicite de chargement, identité éditeur et pin rattaché à une autorité
  indépendante restent non qualifiés. Ni ce PE minimal ni Authenticode cache
  seul ne suffisent. Pas de garantie face à un administrateur hostile, aux
  mappings déjà ouverts ou à une altération privilégiée du système.
- Aucune provenance de **processus Community** n'est observée : il n'y en a
  pas dans ce chemin. PID/heure de création/image et continuité du canal
  doivent être démontrés lors d'une future création contenue, avant reprise.
- Le canal loopback exclusif et le PID observé dans la table TCP ne sont pas
  une authentification mutuelle. Avant tout lancement, il faut une construction
  concrète revue et testée qui protège ses ressources/secrets, lie le canal
  au backend détenu et échoue fermé en cas de substitution ou perte d'identité.
  Aucune commande, authentification improvisée ou libération HOLD n'est ajoutée.
- L'appartenance atomique doit être réutilisée sans repli post-création et
  qualifiée avec le vrai Community. Son résultat sur le faux backend reste
  une preuve distincte. Le budget absolu, les flux malformés/lents, la mort
  du backend/propriétaire et l'arrêt sans résidu devront alors être observés.
- Le premier essai futur exige un EXE installé effectivement accessible dans
  un périmètre autorisé et les garanties précédentes. Réussir HOLD n'autorisera
  toujours ni tunnel, ni admission signée, ni changement du provider public,
  moteur, API ou état de connexion Kermaria.

Pilote source et VM intacts ; production HOME.BZH, hyperviseur, CA/PKI Kermaria
et phase 10E non utilisés. Le module WPF refusé Restricted n'a pas été repris ;
les cibles de suppression groupée refusées n'ont pas été touchées. Aucun secret,
clé ou profil VPN créé, transféré ou enregistré. Le banc opérateur Windows
TLS/TUN/ICMP antérieur reste une preuve séparée de la supervision Rust.

## Références techniques consultées

- [WINTRUST_FILE_INFO](https://learn.microsoft.com/en-us/windows/win32/api/wintrust/ns-wintrust-wintrust_file_info) : handle de fichier déjà ouvert.
- [WINTRUST_DATA](https://learn.microsoft.com/en-us/windows/win32/api/wintrust/ns-wintrust-wintrust_data) : cache seul, révocation, fermeture de l'état.
- [WinVerifyTrust](https://learn.microsoft.com/en-us/windows/win32/api/wintrust/nf-wintrust-winverifytrust) : seul zéro signifie politique acceptée.
- [Rust Reference, external blocks](https://doc.rust-lang.org/reference/items/external-blocks.html) : génération d'import Windows `raw-dylib`.
- [Contrat Rust HOLD Linux](RUST_SUPERVISOR_LAB.md) : garanties et preuves Linux distinctes.
