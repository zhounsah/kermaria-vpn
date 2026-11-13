# Sprint 12.5 — prévol Windows OpenVPN HOLD, LAB_ONLY

> **Complément du 6 novembre 2026, base `fb9cbbc` :** le banc Job décrit plus
> bas est historique. `tests/windows_job.rs` utilise désormais l'affectation
> à la création par `PROC_THREAD_ATTRIBUTE_JOB_LIST`, sans appel ultérieur à
> `AssignProcessToJobObject`. [Implémentation, 54/27 exécutions et limites](WINDOWS_ATOMIC_JOB.md).
> Aucun gate produit n'est levé ; les trois `LaunchBlocker` sont conservés.

Base examinée : `597072e0ba58602928ee8c76d5ef55758db623f9`, branche
`codex/s12-openvpn-preflight`, worktree dédié `s12-openvpn-preflight`.
Essais locaux du 6 novembre 2026 sous Windows x64, Rust 1.99.1,
toolchain `stable-x86_64-pc-windows-gnu`. Aucune qualification Windows Server
2025, MSVC, WDK ou service produit n'est déduite de ces essais.

## Résultat et blocages exacts

**Prévol compilé et testé nativement ; lancement Community Windows non développé
et non qualifié. `Unsupported` conservé.** Le nouvel appel
`windows_preflight::prepare` réserve des ressources après contrôles bornés, mais
son résultat `BlockedPreflight` ne peut jamais devenir une autorisation.
`BlockedPreflight::supervise(self)` consomme et ferme les réservations et renvoie
`Unsupported`. L'entrée existante `windows_probe::supervise_backend()` conserve
ce refus sans créer de processus ni de socket, avec le même diagnostic détaillé.
La feature `test-backend` ne change aucune de ces décisions.

Trois blocages sont exposés sous forme de valeurs typées `LaunchBlocker` :

1. `ExecutableAndDependencyTrustUnavailable` : l'empreinte attendue est fournie
   par l'appelant. Elle n'établit ni provenance officielle, maintenance,
   Authenticode, ni intégrité des DLL/imports et du chemin de chargement. Les
   parents de chemins sont inspectés avant ouverture, sans résolution atomique
   résistante aux substitutions d'ancêtres. Aucun bundle Windows Community de
   confiance n'a été fourni ou qualifié dans cette tâche.
2. `AuthenticatedManagementUnavailable` : le listener exclusif réserve une
   adresse, et la table TCP attribue un contexte de bind ; aucune de ces preuves
   n'authentifie mutuellement les deux extrémités du canal. L'interface management
   documentée est en clair. Le contrôle du PID ne ferme pas les courses,
   duplications de handles et interférences locales. Aucun secret management,
   identifiant VPN ou mécanisme d'authentification alternatif n'a été ajouté.
3. `AtomicContainedLaunchUnqualified` : le banc initial utilisait création
   suspendue puis attachement, avec une fenêtre possible d'enfant suspendu hors
   Job. Le [nouveau banc](WINDOWS_ATOMIC_JOB.md) remplace cette séquence par une
   liste de Jobs passée à `CreateProcessW`. Il établit l'appartenance au retour
   de création et les nettoyages testés sur le faux backend. Il n'est pas un
   lanceur OpenVPN produit ; les effets de toute interruption **interne** à
   l'appel ne sont pas établis par ces essais ni par un contrat exhaustif
   identifié. Le refus de qualification forte est donc conservé.

Le prévol de disponibilité a cherché `openvpn` dans le PATH et
`C:\Program Files\OpenVPN\bin\openvpn.exe` : aucun Community trouvé à ces
emplacements. `C:\Program Files\OpenVPN Connect\OpenVPNConnect.exe` existe,
mais n'a été ni exécuté ni substitué à Community. Ce constat limité ne constitue
pas un inventaire exhaustif de la machine. Aucun téléchargement, installation,
certificat, CA, tunnel, route, identifiant, libération HOLD ou admission positive.
Aucun changement HOME.BZH ni Phase 10E. Aucune procédure précédemment refusée
n'a été relancée, déplacée ou contournée.

## Garanties concrètes du prévol

- Opt-in littéral `LAB_ONLY`, budget strictement positif et au plus 10 secondes.
  Lectures par blocs de 16 Kio avec contrôle d'échéance entre blocs. Les appels
  fichiers, CNG et OS restent synchrones et non annulables : budget coopératif,
  aucune garantie temps réel stricte.
- Chemins absolus locaux classiques sur lettre de lecteur ; refus des chemins
  relatifs, UNC, device/verbatim, ADS, traversées `..` et reparse points observés
  sur le fichier ou ses ancêtres. Les erreurs de lecture/accès ferment le gate.
- Fichiers réguliers non vides : EXE au plus 128 Mio, configuration au plus
  1 024 octets. Ouverture avec `FILE_SHARE_READ` uniquement et
  `FILE_FLAG_OPEN_REPARSE_POINT`. Les handles restent détenus pendant la
  réservation ; écriture, suppression et renommage ordinaires sont refusés par
  Windows, y compris si un writer incompatible était déjà ouvert.
- SHA-256 calculé par **Windows CNG BCrypt**, comparé à la valeur attendue.
  Aucun algorithme cryptographique réimplémenté. Les tests utilisent le vecteur
  public `abc` dans un fichier `inert.exe` **jamais exécuté** : le gate ne prétend
  vérifier ni format PE, ni signature, ni identité OpenVPN. Un mapping writable
  préexistant ou une interférence privilégiée ne sont pas exclus.
- Comparaison octet pour octet avec `HOLD_CONFIG`, gabarit inerte sans remote,
  inclusion, script, plugin ou chemin de secret. Il impose `dev null`,
  `route-noexec`, `ifconfig-noexec`, `management-hold` et
  `management-query-passwords`. Il n'est **pas** une configuration exécutable
  qualifiée : ancre TLS et canal management de confiance manquent. Même les
  ajouts de commentaires ou les changements de fins de ligne sont refusés.
- Job sans nom, non héritable, `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` seul, sans
  option breakaway. Le Job du prévol reste vide. Le test natif relit les flags
  par `QueryInformationJobObject`. Ce mécanisme n'est pas un bac à sable.
- Listener éphémère `127.0.0.1`, `SO_EXCLUSIVEADDRUSE` avant bind ;
  `WSASocketW(OVERLAPPED | NO_HANDLE_INHERIT)` dès création. Aucun accept ni octet
  envoyé par le prévol. Fermeture de tous les handles à l'abandon, au refus ou au
  déroulement normal d'une panique ; aucune garantie sur `panic=abort` autre que
  les fermetures de handles réalisées par Windows à la mort du processus.

Les informations publiques se limitent au port local et aux raisons typées de
blocage ; ni contenu de fichier, chemin privé, digest ni secret n'est journalisé.

## Observation HOLD et corrections Windows

Le banc passif existant `observe_hold_and_stop` conserve son parser de 16 lignes
au plus, 1 024 octets par ligne, un budget commun acceptation/lecture et deux
relevés TCP sur le même enfant. Il ne lance pas OpenVPN et n'écrit aucun octet
management. La lecture reste déclarative, sans preuve d'identité ou de connexion.

Une exécution du nouveau banc Job a exposé `WouldBlock` sur une socket acceptée
avant réception des octets. Les sockets acceptées sont maintenant explicitement
repassées en mode bloquant avant toute lecture avec timeout restant. Le nouveau
test HOLD retardé de 120 ms évite de masquer cette course par des données déjà
en tampon. Une autre exécution parallèle a constaté un port restant accessible
après fermeture de son listener : le socket brut initial était héritable. Le
listener est désormais créé non héritable atomiquement ; contrôle natif du flag
et test avec enfant sans rapport valident cette correction. Les cinq répétitions
finales des bancs HOLD/Job ont réussi après ces corrections.

Le collecteur TCP remplace aussi `chunks_exact(6)` par `as_chunks::<6>().0.iter()`
sur sa tranche de longueur exactement `count * 6`, pour le contrôle Clippy de
la toolchain disponible ; sa sémantique de validation reste identique.

## Tests réellement exécutés

Depuis le worktree dédié, avec le répertoire temporaire des tests sous
`crates/kvp-openvpn/target/tmp` pour la recette finale :

```powershell
$env:PATH = 'C:\Users\zhounsah\.cargo\bin;' + $env:PATH
$taskTemp = Join-Path (Get-Location) 'crates\kvp-openvpn\target\tmp'
New-Item -ItemType Directory -Path $taskTemp -Force | Out-Null
$env:TEMP = $taskTemp
$env:TMP = $taskTemp
cargo fmt --manifest-path crates/kvp-openvpn/Cargo.toml -- --check
cargo clippy --manifest-path crates/kvp-openvpn/Cargo.toml --all-targets --features test-backend --offline -- -D warnings
cargo test --manifest-path crates/kvp-openvpn/Cargo.toml --features test-backend --offline
cargo test --manifest-path crates/kvp-openvpn/Cargo.toml --offline
```

Recette avec `test-backend` : **47 exécutions réussies, zéro échec**. Le test de
relecture des flags du Job est exécuté dans la bibliothèque puis dans le module
privé repris par le banc d'intégration ; il y a 46 tests distincts. Les tests
`real_management_hold`, `real_openvpn_version`, `real_supervisor_hold` et le
superviseur Unix sont exclus par `cfg` sous Windows : zéro exécution, aucune
nouvelle preuve OpenVPN réel. La recette sans feature exécute 27 tests, dont
les cinq tests du gate ; aucun faux backend n'est alors lancé.

Tests nouveaux ou étendus pertinents :

| Fichier | Vérifications exactes |
| --- | --- |
| `tests/windows_preflight.rs` (5) | `native_reservations_pin_files_but_cannot_authorize_launch`, `rejects_bad_hash_and_configuration_without_leaking_locks`, `rejects_missing_opt_in_invalid_deadlines_paths_and_oversize`, `drop_and_unwind_release_all_reservations`, `existing_writer_missing_file_and_expired_budget_fail_closed` |
| `src/windows_job.rs` | `native_job_has_kill_on_close_without_breakaway_flags` : lecture réelle des limites Windows |
| `tests/windows_job.rs` (2 + relecture des flags) | `suspended_child_dies_on_last_job_close_without_running`, `last_job_close_kills_fake_parent_and_descendant` : handles processus signalés après fermeture du dernier handle Job, sans kill manuel sur le chemin de réussite avant assertions |
| `src/windows_lab.rs` | `native_listener_handle_is_not_inheritable` : lecture réelle du flag du handle |
| `tests/windows_lab.rs` (2 ajouts, 11 au total) | `delayed_hold_inside_budget_is_not_premature_timeout`, `unrelated_child_cannot_keep_listener_alive_by_inheritance` ; maintien des refus mauvais PID, notification interdite, overflow, silence, drip, et bind concurrent `SO_REUSEADDR` |

Après les courses observées puis corrigées, répétition ciblée **cinq fois** :

```powershell
for ($attempt = 1; $attempt -le 5; $attempt++) {
    cargo test --manifest-path crates/kvp-openvpn/Cargo.toml --features test-backend --offline --test windows_lab --test windows_job --quiet
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}
```

Chaque passage : 11 tests HOLD/listener + 3 tests Job réussis. Tous les processus
de ces bancs sont le **faux backend Rust**, pas un exécutable Community.
L'enfant Job est créé suspendu avec héritage de handles désactivé, assigné avant
reprise ; le descendant est créé par le faux parent et reste dans le Job.
Ces constats prouvent les primitives Windows exercées et leur nettoyage dans
ces scénarios, pas une supervision opérationnelle d'OpenVPN.

## Références techniques consultées

- [OpenVPN — management en clair, TCP/Unix, HOLD](https://openvpn.net/community-docs/management-interface/).
- [Microsoft — WSASocketW, NO_HANDLE_INHERIT](https://learn.microsoft.com/en-us/windows/win32/api/winsock2/nf-winsock2-wsasocketw).
- [Microsoft — accept et propriétés de la socket acceptée](https://learn.microsoft.com/en-us/windows/win32/api/winsock2/nf-winsock2-accept).
- [Microsoft — Job Objects, descendants et fermeture](https://learn.microsoft.com/en-us/windows/win32/procthread/job-objects).
- [Microsoft — flags de création de processus](https://learn.microsoft.com/en-us/windows/win32/procthread/process-creation-flags).

Les documents de sprint partagés ne sont pas modifiés : le périmètre demandé
limite toutes les modifications à cette crate et à ses documents/tests directs.
