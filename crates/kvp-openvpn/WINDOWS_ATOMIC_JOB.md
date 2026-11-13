# Sprint 12.5 — Job à la création, faux backend Windows LAB_ONLY

Travail exclusivement dans
`C:\Users\zhounsah\AppData\Local\KermariaVPN\BuildRuns\s12-openvpn-atomic-job`,
branche `codex/s12-openvpn-atomic-job`, base propre
`fb9cbbc166ebc33baf28d95baf394f2cc1d46085`.
Recette du 6 novembre 2026, terminée avant le relevé `2026-11-06T06:33:01Z`.
Hôte observé : Windows 11 Entreprise x64 `10.0.26300`, Rust `1.99.1`
(`58cf8f9c3`, 2026-10-13), Cargo `1.99.1`, cible
`x86_64-pc-windows-gnu`. MSVC, Windows Server 2025 et autres versions Windows
ne sont pas qualifiés par cette recette.

## État réellement livré

**Implémenté, compilé et testé nativement : affectation au Job dans l'appel de
création pour le seul faux backend épinglé, sous `test-backend` et `LAB_ONLY`.**
Le banc ne fait plus création → `AssignProcessToJobObject` → reprise.
Il fournit directement `PROC_THREAD_ATTRIBUTE_JOB_LIST` à `CreateProcessW`.
La documentation Microsoft décrit l'affectation avant l'exécution du thread
initial. L'appartenance au Job exact est relue au retour, avant reprise.

**Refus produit maintenu et qualification forte non acquise.**
`windows_probe::supervise_backend()` et `BlockedPreflight::supervise(self)`
retournent toujours `Unsupported`, avec ou sans la feature. Les trois
`LaunchBlocker` restent inchangés. Ni provenance du bundle et de ses DLL, ni
authentification mutuelle du management ne sont démontrées. Les tests ne
démontrent pas tous les effets possibles d'une terminaison de l'appelant
pendant l'exécution interne de `CreateProcessW`.

## Contrat Microsoft et portée du mot atomique

La [référence UpdateProcThreadAttribute](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-updateprocthreadattribute)
documente `PROC_THREAD_ATTRIBUTE_JOB_LIST`, sa liste de handles, leur ordre,
et la durée de vie de la valeur jusqu'à destruction de la liste. Cette option
est documentée à partir de Windows 10 et Windows Server 2016. L'article de
Raymond Chen [création directement dans un Job](https://devblogs.microsoft.com/oldnewthing/20230209-00/?p=107812)
présente cette option comme la solution à la fenêtre entre création suspendue
et affectation ultérieure ; il explicite l'ordre avant le thread initial.

Les références [InitializeProcThreadAttributeList](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-initializeprocthreadattributelist),
[STARTUPINFOEXW](https://learn.microsoft.com/en-us/windows/win32/api/winbase/ns-winbase-startupinfoexw)
et [CreateProcessW](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-createprocessw)
décrivent le dimensionnement en deux appels, le flag
`EXTENDED_STARTUPINFO_PRESENT`, la taille EX dans `cb` et les handles retournés.
Le banc utilise ces API documentées, sans API interne ni dépendance nouvelle.

Ces sources n'établissent pas un contrat transactionnel exhaustif pour toutes
les interruptions internes à l'appel, ni pour tous les chemins d'exécution
du processus en construction. Les discussions Microsoft Q&A sur
[l'appelant mort pendant la création](https://learn.microsoft.com/en-us/answers/questions/6031453/windows-createprocessw-with-proc-thread-attribute)
et [le dernier handle fermé pendant cet appel](https://learn.microsoft.com/en-us/answers/questions/6044218/createprocessw-with-job-list-what-happens-if-the-c)
signalent également cette limite documentaire. Ce sont des discussions de
support, pas une extension normative du contrat Win32. Elles ne prouvent pas
non plus l'existence d'un enfant survivant hors Job.

Ici, « à la création » désigne l'affectation fournie à l'API et l'ordre documenté
avant le thread initial. **Aucune garantie universelle de rollback à chaque
micro-étape interne n'est revendiquée.** Les barrières du banc sont avant l'appel
et après son retour ; aucune interruption au milieu du noyau n'est instrumentée.
Le refus `AtomicContainedLaunchUnqualified` reste donc pertinent pour une
exigence produit plus forte.

## Implémentation et réservations

- `src/windows_atomic_lab.rs` est inclus uniquement par le binaire
  `tests/fixtures/fake_backend.rs`, requis par `test-backend`. La bibliothèque
  `src/lib.rs` ne l'inclut pas et ne fournit aucune API de lancement LAB.
- Le banc appelle le seul artefact `CARGO_BIN_EXE_kvp-openvpn-fake-backend`.
  Le faux superviseur relance uniquement `current_exe()`, sous son nom exact.
  Aucun chemin d'exécutable, commande shell, argument libre de backend ou
  configuration OpenVPN n'est accepté. Les scénarios et la commande enfant
  sont fixes ; seul le port numérique local du banc varie.
- L'image est gardée ouverte avec `FILE_SHARE_READ` seul et
  `FILE_FLAG_OPEN_REPARSE_POINT` ; les reparse points observés du chemin et de
  ses ancêtres sont refusés. Ce verrouillage de fichier de test ne prouve ni
  provenance, ni Authenticode, ni résistance atomique aux substitutions
  d'ancêtres ou à un acteur privilégié. Aucune empreinte fournie par un
  appelant ne devient une autorisation de lancer un autre binaire.
- Le même `KillJob` que le prévol est réutilisé, avec une implémentation
  `AsRawHandle`. Job sans nom, handle non héritable, seul flag de limite
  `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, aucun breakaway.
- La liste opaque est détenue par RAII dans un stockage aligné de `usize`.
  La valeur tableau de handles reste vivante jusqu'à
  `DeleteProcThreadAttributeList`, avant libération du stockage. Tout échec
  d'initialisation, de mise à jour ou de création retourne une erreur ; aucun
  repli vers création sans attribut, attachement tardif ou protections réduites.
- `STARTUPINFOEXW` initialise `cb = sizeof(STARTUPINFOEXW)` ; application absolue
  explicite, ligne mutable, `bInheritHandles=FALSE`, attributs de sécurité NULL,
  `CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED`.
  La suspension sert à observer avant reprise ; elle n'est pas le mécanisme
  d'affectation au Job. `IsProcessInJob` vérifie le Job exact avant toute reprise.
- Le propriétaire conserve seul le handle Job : il n'est ni dupliqué ni transmis
  au processus de test. Les handles thread/processus et le Job sont RAII ;
  l'abandon du garde ferme le Job avant les handles enfant. Le rollback normal
  attend aussi le handle processus. Les descendants ordinaires héritent du Job
  selon les [règles documentées des Job Objects](https://learn.microsoft.com/en-us/windows/win32/procthread/job-objects).
- Les sockets loopback ne transportent que les barrières du banc et des PID,
  avec lignes et délais bornés. Elles ne constituent pas un canal management
  authentifié. Aucune commande HOLD, auth, requête de mot de passe ou libération
  management n'est ajoutée. Le Job n'est pas un bac à sable.

## Preuves Windows observées

`tests/windows_job.rs` exécute dix tests (neuf propres au banc et la relecture
existante des limites du Job). Les observations portent sur de vrais handles
Windows, mais tous les processus exercés sont des doubles Rust.

| Scénario | Observation et assertion |
| --- | --- |
| Mort avant création | Arrêt brutal du faux superviseur à `READY`, avant ordre `create` ; aucune création demandée, aucune connexion descendant observée. |
| Mort après création, avant reprise | `CREATED … IN_JOB` après `IsProcessInJob` sur le Job exact ; handle enfant non signalé ; arrêt brutal du propriétaire ; handle enfant signalé sous le délai de test de 3 s. |
| Mort avec arbre actif | Reprise, descendant connecté et vivant, appartenance du descendant au même Job relue ; arrêt brutal du propriétaire ; handles des deux processus signalés, sockets d'observation encore ouvertes. |
| Fermeture normale du dernier handle Job | Même arbre ; ordre `stop`, propriétaire vivant à la barrière `STOPPED`, handles enfant et descendant signalés avant autorisation de sortie du propriétaire. |
| Rollback après création | Abandon explicite, panique injectée et échec natif de `ResumeThread` avec un handle du mauvais type (`6`, `ERROR_INVALID_HANDLE`) ; enfant arrêté sans reprise, sans connexion descendant observée. Le propriétaire reste vivant à `STOPPED` dans les cas sans panique. |
| Perte du contrôle du banc | EOF après création suspendue ; retour en erreur et enfant arrêté ; sortie du propriétaire en erreur. |
| Échecs d'attribut et de création | `UpdateProcThreadAttribute` reçoit une taille nulle (`24`, `ERROR_BAD_LENGTH`) ; `CreateProcessW` reçoit une liste avec handle NULL (`6`, `ERROR_INVALID_HANDLE`). Une paire de préparation puis 32 paires mesurées ; aucun lancement de remplacement ni connexion descendant observé. |
| Ressources et refus | Comptage natif de handles stable après préparation ; Job non héritable et limites relues ; opt-in absent ou scénario inconnu refusé avant connexion du superviseur. |

Observation de la recette complète : `ROLLBACK 117 120 120 24 6` : handles à
froid, avant et après les 64 échecs mesurés, puis les deux erreurs natives.
Les premières recettes ciblées ont exposé deux hypothèses erronées du test :
comptage avant le tout premier appel (`115 → 118`) et code supposé `87` au lieu
du `24` réellement renvoyé. L'origine interne des trois handles supplémentaires
à froid n'a pas été instrumentée ; la mesure après préparation est stable.
Ces échecs ne sont pas présentés comme des recettes réussies.

Sur les chemins de réussite, le banc ne tue jamais manuellement l'enfant ou
le descendant pour établir une assertion. Il tue seulement le faux propriétaire
dans les scénarios de mort brutale. Les attentes de 3 s et les délais de contrôle
de 5 s sont des critères locaux de test, pas des garanties temps réel Windows.
Le relevé final `Win32_Process` ne retourne aucun faux backend encore actif.

## Recette exécutée, codes 0

Depuis ce worktree, `TEMP` et `TMP` placés sous
`crates/kvp-openvpn/target/tmp` :

```powershell
$env:PATH = 'C:\Users\zhounsah\.cargo\bin;' + $env:PATH
cargo fmt --manifest-path crates/kvp-openvpn/Cargo.toml -- --check
cargo clippy --manifest-path crates/kvp-openvpn/Cargo.toml --all-targets --features test-backend --offline -- -D warnings
cargo clippy --manifest-path crates/kvp-openvpn/Cargo.toml --all-targets --offline -- -D warnings
cargo test --manifest-path crates/kvp-openvpn/Cargo.toml --features test-backend --offline -- --nocapture
cargo test --manifest-path crates/kvp-openvpn/Cargo.toml --offline
```

Avec feature : **54 exécutions réussies, zéro échec, zéro ignoré** (53 tests
distincts : le même test de limites est compilé dans la bibliothèque et le banc).
Sans feature : **27 exécutions réussies**, zéro faux backend lancé. Les suites
OpenVPN réel et superviseur Linux sont exclues par `cfg` sous Windows : zéro
exécution. Les paniques des tests de nettoyage existants sont attendues et
récupérées ; elles ne sont pas des tests en échec. Les cinq tests du prévol et
le test du refus `supervise_backend` continuent de vérifier `Unsupported`.

Journaux locaux non versionnés sous `target/atomic-job-evidence/` ; fmt n'a
produit aucune sortie. SHA-256 des journaux de la recette :

| Journal | SHA-256 |
| --- | --- |
| `clippy-default.txt` | `587D9AE907785E853B870E21CD2A24951CDC7F44C8A2BE86FCACDB920617CD93` |
| `clippy-test-backend.txt` | `55B6FFFA0A8957561606D3F407E1381B395166CC54C7FC2D984072A5EAC2347A` |
| `tests-default.txt` | `E052B61327140B5D478CC07452C142438CFE9FB7576DD3686BC3E23E011C3157` |
| `tests-test-backend.txt` | `2E4FAFCFCA6CEAF3CB2DEC23E875E62D95CA6B93B9B3DD539D732BC6E3574ABD` |

Faux backend exercé : `target/debug/kvp-openvpn-fake-backend.exe`, SHA-256
`3C3788C4D04B0A1F0BD2A8EF81FE6FA8239B1717582CE100207812F0DB4C7588`.

Les modifications restent limitées à cette crate et ses documents/tests
directs. L'état de cet incrément est consigné ici et dans `WINDOWS_PREFLIGHT.md` ;
les documents de sprint partagés ne sont pas réécrits. Aucun OpenVPN réel,
tunnel, route, authentification positive, secret ou admission produit.
Aucun changement HOME.BZH, aucune tentative VM ; Phase 10E reste suspendue.
