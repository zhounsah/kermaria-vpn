# Nettoyage local des sorties de compilation — 2–3 décembre 2026

## Résultat observé

Objectif propriétaire : libérer entre 70 et 100 Go sur le disque local, sans perturber les deux chantiers de qualification.

**PASS pour le nettoyage : 75 588 837 376 octets nets libérés, soit 75,59 Go / 70,40 Gio.** Mesure finale du 2 décembre à 23:06:57 UTC, soit le 3 décembre à 00:06:57 à Paris. Des compilations indépendantes restent actives ; les valeurs sont des mesures d'espace libre du volume.

| Mesure C: | Octets | Go décimaux |
|---|---:|---:|
| Libre avant inventaire | 112 959 315 968 | 112,96 |
| Libre après suppression et vérification | 188 548 153 344 | 188,55 |
| Gain net observé | 75 588 837 376 | 75,59 |

La suppression a retiré **215 répertoires et 178 698 fichiers**, représentant **79,38 Go logiques**. Le gain physique observé est mesuré séparément ; il ne se déduit pas de cette somme logique.

## Contenu retiré et exclusions

La [liste contrôlée](allowlist.json), SHA-256 `ca85e809c4534ee5f095aa462e2232e5e15e06ffc847c25d5046613f7bd7c356`, décrit chaque chemin, son volume et sa justification. Le [journal](deletions.jsonl) ne contient que des suppressions de cette liste, sans doublon ni chemin encore présent.

| Contenu régénérable retiré | Go logiques |
|---|---:|
| Cache Cargo `target/debug` | 21,57 |
| Caches Cargo historiques G8 | 8,34 |
| Sorties intermédiaires des MSI P0 1.0.50 à 1.0.54 | 17,65 |
| Sorties intermédiaires des anciens MSI serveur 1.0.38 à 1.0.49 | 31,82 |

Les MSI, provenances et archives situés à la racine des anciens dossiers de build sont conservés. Les sources et fixtures non classées comme sorties régénérables sont conservées. Aucun worktree, branche, commit, VM, disque virtuel ou checkpoint n'a été supprimé.

Exclusions confirmées par LEAD-SSL et LEAD-IPSEC avant suppression : `Releases/` intégral, les deux worktrees actifs et leurs builds, `.codex/archives/`, `.codex/native-engine-20261117/`, `.codex/managed-router-work-20261130/`, `.codex/builds/site-ipsec-20261201/`, `.codex/builds/ssl-p0-20261202-evidence/`. Les anciens clones `c112` et `c113` sont aussi conservés. Les répertoires dont un nettoyage avait été refusé par la politique d'exécution n'ont pas été ciblés par cette campagne.

## Vérification

- [Précontrôle](dry-run.txt) : 215 répertoires validés, aucune suppression avant activation explicite de la liste.
- [Vérification finale](verification.json) : aucun chemin inattendu, doublon, répertoire supprimé encore présent ou chemin protégé manquant ; aucun écart sur les fichiers locaux préexistants modifiés ni sur les 289 fichiers de `Releases/`.
- MSI client 1.0.16 et serveur 1.0.54 : SHA-256 et tailles identiques avant/après, signatures Authenticode `Valid`. Voir les relevés [avant](retained-msi-before.json) et [après](retained-msi-after.json).
- Dépôt officiel sur `main`, HEAD initial `36b3bb79` inchangé pendant la suppression. Les modifications préexistantes d'`AGENTS.md`, `PROJECT_STATE.md`, de la préparation WAN et du banc ingress sont préservées.
- `git diff --check` : sortie 0. Aucun moteur n'a été recompilé pour ce nettoyage ; les caches supprimés seront régénérés par les prochains builds qui en ont besoin.

Le premier précontrôle avait rejeté à tort une date : `ConvertFrom-Json` avait déjà produit un `DateTime`, puis une conversion texte sous `fr-FR` avait interprété le 2 décembre comme le 12 février. Le type date est désormais conservé avant conversion UTC ; le précontrôle complet a ensuite réussi. Aucune suppression n'avait eu lieu avant cette correction.

Le graphe local existant a été interrogé pour les dépendances de build ; sa [sortie](graph-query.txt) ne prouve pas l'usage actuel des caches. La décision de suppression repose sur l'inventaire réel, les marqueurs/structures de compilation, les références des scripts et les exclusions des responsables. Parcours Graphify local : budget de sortie 900 tokens, aucun appel LLM/API pour cette requête.

## Commandes reproductibles et portée

L'inventaire complet reste local et ignoré par Git. Les scripts de préparation ne suppriment rien. `Remove-VerifiedBuildOutputs.ps1` résout et vérifie chaque chemin absolu sous le seul dépôt, refuse le contenu suivi, les protections, les changements post-inventaire, les processus utilisant les chemins et les points de réanalyse. La suppression utilise uniquement `Remove-Item -LiteralPath` dans PowerShell et journalise chaque résultat.

```powershell
python docs/evidence/local-build-cleanup-20261202/inventory.py
python docs/evidence/local-build-cleanup-20261202/prepare_plan.py
& 'docs\evidence\local-build-cleanup-20261202\Remove-VerifiedBuildOutputs.ps1' -AllowListHash ca85e809c4534ee5f095aa462e2232e5e15e06ffc847c25d5046613f7bd7c356
& 'docs\evidence\local-build-cleanup-20261202\Remove-VerifiedBuildOutputs.ps1' -AllowListHash ca85e809c4534ee5f095aa462e2232e5e15e06ffc847c25d5046613f7bd7c356 -Execute
python docs/evidence/local-build-cleanup-20261202/verify_cleanup.py
```

La liste est une preuve datée de cette opération, pas une autorisation réutilisable pour une autre campagne. Le gain mesuré concerne le volume C: local. Aucun gain du dépôt Veeam, aucune purge de points de restauration et aucun compactage de disque virtuel ne sont revendiqués.
