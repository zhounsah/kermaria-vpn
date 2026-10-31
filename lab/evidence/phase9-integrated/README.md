# Validation intégrée phase 9 — `LAB_ONLY`

Campagne du 31 octobre 2026 sur les sources intégrées du dépôt, RDC-07 et WSL2. Les [versions des outils exécutés](environment.txt) sont relevées séparément des outils WDK non exécutés. Aucun service SCM ni pilote n'a été installé, aucune interface, route ou DNS n'a été modifiée et aucun équipement HOME.BZH n'a été touché. Les tests C utilisent des types NDIS fictifs ; ils ne constituent ni une compilation WDK ni un test noyau. La [préparation de la VM WDK](../phase9-wdk/README.md) est documentée séparément.

| Contrôle | Résultat observé | Journal |
|---|---|---|
| Rust `cargo test --workspace --offline --locked` sous WSL2 avec le cache Cargo local et un répertoire cible Linux | **77 réussis, 0 échec, 2 bancs ignorés** | [rust-tests-target-linux.txt](rust-tests-target-linux.txt) |
| Rust `cargo fmt --all -- --check` et Clippy `--workspace --all-targets --offline --locked -- -D warnings` | Réussis | [rust-fmt.txt](rust-fmt.txt), [rust-clippy.txt](rust-clippy.txt) |
| Modèles C du pilote avec GCC, `-Wall -Wextra -Werror` et ASan/UBSan | 12 bancs réussis. Script copié temporairement en LF pour exécution WSL ; copie supprimée après le test. | [c-models.txt](c-models.txt) |
| Agent .NET, WPF et API .NET en Release | Trois compilations réussies | [agent-build.txt](agent-build.txt), [wpf-build.txt](wpf-build.txt), [api-build.txt](api-build.txt) |
| Tests .NET API et client | Réussis, avec les nouveaux cas de capacités/compteurs et de service/IPC/fournisseur indisponible | [api-tests.txt](api-tests.txt), [client-tests.txt](client-tests.txt) |
| Agent en mode processus `LAB_ONLY` | Deux cycles démarrage, lecture IPC, arrêt réussis. **Ce n'est pas un essai SCM.** | [client-process-lab.txt](client-process-lab.txt) |
| Console Web | 7 tests réussis ; build TypeScript/Vite réussi | [web-tests.txt](web-tests.txt), [web-build.txt](web-build.txt) |

Le premier lancement Rust hors ligne a échoué car le cache Cargo WSL par défaut ne contenait pas `thiserror` ([journal](rust-tests.txt)). Une tentative réseau a rencontré un délai de connexion à crates.io puis a été arrêtée ([journal](rust-tests-online.txt)). Un essai utilisant le cache local mais construisant les artefacts sur le volume Windows a été interrompu après des compilations lentes, sans diagnostic de code ([journal](rust-tests-final.txt)). Le lancement final ci-dessus a utilisé le même cache et un répertoire cible sous Linux ; il s'est terminé avec succès. Ces essais préparatoires ne sont pas comptés comme des échecs des tests Rust.

Aucune commande `cl.exe`, MSBuild, InfVerif ou Inf2Cat n'a été exécutée dans la VM WDK, qui est encore sans Windows. Aucun SYS, PDB ou CAT n'est issu de cette campagne. Le candidat INX n'est pas revendiqué comme INF validé. Les preuves L2/L3 Linux antérieures ne sont pas une preuve de tunnel Ethernet Windows.
