# Analyse WDK du candidat RX — `c101ec2` — LAB_ONLY

Le 1er novembre 2026, le candidat du commit `c101ec28a6bb7aeac97a4fcdd54b432cfeeba621` a été analysé dans une extraction distincte de la VM de construction `KVP-WDK-BUILD-LAB`. L'archive vérifiée dans l'invité porte le SHA-256 `C5974F4449929A3203E793781B86015112D7277DDD895F5044C6C31BBF215621`.

La reconstruction Release x64 avec `/p:KvpLabDataCandidate=true`, `/analyze` et `DriverRecommendedRules.ruleset` rend **0**, avec **0 avertissement et 0 erreur**. Le [journal complet](analysis.log) montre les définitions candidates, les plugins WDK et les 25 unités C du projet ; le [XML agrégé](nativecodeanalysis.xml) contient `<DEFECTS />`. Le [résumé](summary.json), la commande et les journaux sont archivés ici après transfert en mémoire et vérification SHA-256. Les XML individuels et le binlog restent dans `C:\LAB_ONLY\analysis-candidate-c101ec2` dans l'invité.

La chaîne est EWDK `26100.6584`, WDK `10.0.26100.0`, MSVC `19.44.35209`, MSBuild `17.14.10.27608`. SDV et CodeQL n'ont pas été exécutés. L'absence de diagnostic ne prouve pas la sûreté des courses ni l'exécution Windows ; aucun pilote n'a été installé ou chargé.
