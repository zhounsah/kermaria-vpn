# Analyse WDK du pont candidat — `a0462a2` — LAB_ONLY

Le 1er novembre 2026, le candidat du commit `a0462a2aee8d93d2ef69465173cfed054c200987` a été analysé dans une extraction distincte de la VM de construction `KVP-WDK-BUILD-LAB`. L'archive vérifiée dans l'invité porte le SHA-256 `91192397C3CF9215CBA0BF63E33818D417196BC9F397EB776444AD5D60A9487B`.

La reconstruction Release x64 avec `/p:KvpLabDataCandidate=true`, `/analyze` et `DriverRecommendedRules.ruleset` rend **0**, avec **0 avertissement et 0 erreur**. Le [journal complet](analysis.log) montre les définitions candidates, les plugins WDK et les 25 unités C du projet ; le [XML agrégé](nativecodeanalysis.xml) contient `<DEFECTS />`. Le [résumé](summary.json), la commande et les journaux sont archivés ici après transfert en mémoire et vérification SHA-256. Les XML individuels et le binlog restent dans `C:\LAB_ONLY\analysis-candidate-a0462a2` dans l'invité.

La chaîne est EWDK `26100.6584`, WDK `10.0.26100.0`, MSVC `19.44.35209`, MSBuild `17.14.10.27608`. SDV et CodeQL n'ont pas été exécutés. L'absence de diagnostic ne prouve pas la sûreté des courses ni l'exécution Windows ; aucun pilote n'a été installé ou chargé.
