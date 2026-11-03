# Phase 10D — intégration orchestrée après `a8c37e5`

Relevé du 3 novembre 2026. Branche `lab/p10-realdata-trial-01`, base propre `a8c37e56e34f97c5a79ac37871fe1406151eb706`. Les trois sous-agents ont travaillé dans des worktrees séparés ; attente passive de l'orchestrateur entre `22:06:48` et au plus tard `22:11:09` UTC, environ 4 min 21 s. La limite initiale de threads a été résolue en fermant les agents déjà terminés de la campagne précédente ; les trois nouveaux agents ont ensuite travaillé en parallèle.

## Intégration et vérification

| Lot | Commits source → intégration | Contrôle |
| --- | --- | --- |
| A, diagnostics IPC | `e65d2e1` → `4c6112e` | Stades horodatés et codes fixes sans exception brute ; tests à doubles, aucune exécution SCM native. |
| B, contrat NDIS | `c516f4d`, correction de revue `9b5fdb4` → `67ad992`, `be0db14` | Le cas KVB1 doit refuser KPR1 avant toute double présence. Seuls tests et documents changent. |
| C, corrélation | `19a3272` → `37a12d6` | Évaluateur hors VM ; résultat toujours `NON PROUVÉ`, même avec des déclarations `real` complètes. |

| Journal | Code | Résultat |
| --- | ---: | --- |
| [dotnet-agent-build.log](dotnet-agent-build.log) | 0 | Agent .NET 10 Release, zéro avertissement et zéro erreur |
| [dotnet-suite.log](dotnet-suite.log) | 0 | 31 groupes locaux, dont probe simulé ; aucun IPC SCM natif |
| [c-candidate.log](c-candidate.log) | 0 | Variante candidat, stubs NDIS et ASan/UBSan |
| [c-trial.log](c-trial.log) | 0 | Variante DATA_TRIAL, KVB2/présences/epoch/nonce et refus KVB1 simulés |
| [c-pause.log](c-pause.log) | 0 | Worker périmé après Pause/Restart simulé |
| [c-cleanup.log](c-cleanup.log) | 0 | Drainage/CLEANUP simulés |
| [python.log](python.log) | 0 | Cinq tests de l'évaluateur de corrélation |
| [correlation-example.log](correlation-example.log) | 2 attendu | Exemple synthétique `NON PROUVÉ`, sept étapes manquantes |
| [rust.log](rust.log) | 0 | Serveur/transport, 50 tests réussis et 2 ignorés ; QUIC loopback synthétique |

La revue B a révélé deux défauts du **nouveau banc**, sans défaut pilote établi : le cas DATA_TRIAL était hors de sa garde de compilation (premier test candidat code 1), puis il attendait à tort `KPR1 == STATUS_SUCCESS` depuis KVB1 (premier test DATA_TRIAL code 1). La correction exige le refus de KPR1 ; les quatre bancs ci-dessus passent ensuite. Pendant l'exécution du sous-agent B, WSL ne répondait même pas à `/bin/true` : ses essais interrompus ne sont pas comptés comme tests passés.

Le service `KermariaVpnLabAgent` a été installé dans la VM isolée par l'opérateur avant cette continuation, mais reste arrêté ; l'autotest natif sous son jeton a été refusé par le contrôle d'exécution et n'a pas été retenté. Aucun accès VM, changement de pilote, redémarrage, checkpoint, déploiement, ou essai Windows ↔ NDIS ↔ QUIC n'a eu lieu pendant cette intégration. Les journaux locaux ne permettent pas de déclarer la phase 10D terminée.
