# Compilation EWDK exacte 10D — tentative incomplète

**Statut DATA_TRIAL : NON VALIDÉ.** Le 3 novembre 2026, commit source figé `a8b78f72db5ad5a93e67cafb01dc9b3f0112bcc6`, branche isolée `codex/overnight-wdk-exact-a8b78f72`. Le worktree de `lab/p10-realdata-trial-01` était propre et pointait sur ce commit au début. `main` était à `47346a82057d21c2c5a0ef1f64c5f802ef5a10fa`, avec trois chemins de tests RX non suivis préexistants.

Comparaison Git avec `572a00b3eae97eb5f9bc478d480680e4a2f163bf` : aucun changement sous `windows/driver` hors `windows/driver/tests/` ; six fichiers de tests diffèrent. Cela ne démontre pas une équivalence binaire de builds. Archive Git du répertoire pilote, SHA-256 `E25B9DE86EDF638CABA3900796BC5F6FDFA7B3D6788344461DA285E63F8EE99E` ; le lanceur standard contrôle son hash dans la VM. Le contrôle des fichiers extraits de l'archive a été parcouru sans erreur avant le lancement trial ; le nombre de fichiers n'a pas été enregistré car le lanceur s'est interrompu avant son manifeste.

Prévol à 23:52:42 +01:00 : VM `KVP-WDK-BUILD-LAB`, identifiant `e44d8b9f-0649-47e4-be63-065f9a761631`, démarrée, switch privé attendu, Secure Boot actif, environnement EWDK et MSBuild présents, aucun processus MSBuild/cl actif. Outils relevés : MSBuild `17.14.10.27608`, VCTools `14.44.35207` ; le chemin du SDK est dans `standard-candidate/ewdk-environment.txt`.

Le lanceur `windows/driver/invoke-ewdk-memory-lab.ps1` a réussi standard et candidat Debug/Release x64 et InfVerif, tous codes 0, `SignMode=Off`, installation non tentée. Ses journaux, codes et `summary.json` ont été récupérés et vérifiés au transfert dans `standard-candidate/`. Ces variantes ne sont pas DATA_TRIAL.

Le batch trial enregistré est la référence `wdk-9d45ebf-01/trial-build.cmd` avec remplacement du seul répertoire. Options : `/p:Platform=x64 /p:SignMode=Off /p:KvpLabDataCandidate=true /p:KvpLabRealDataTrial=true`, successivement `/p:Configuration=Debug` et `Release`. L'exécution à environ 23:55 a produit :

| Étape | Observation | Conclusion |
| --- | --- | --- |
| Debug | `trial-Debug.exitcode` = **-1** ; journal et binlog vides ; message système « fichier utilisé par un autre processus » | ÉCHEC ; fichier verrouillé et cause exacte inconnus. |
| Release | Démarrée malgré l'échec Debug ; journal MSBuild : génération réussie, 0 avertissement, 0 erreur ; aucun `trial-Release.exitcode` | INCOMPLET ; succès non établi. |

À 23:55:54 +01:00, la lecture seule indique aucun processus MSBuild/cl actif, pas de SYS Debug et un SYS Release SHA-256 `BD1F9433BCBA45002642A5B68AA0818CA53DCBB27F2F078ABE115E9018F46F79` ; détails dans `guest-observation.json`. Signature de ce SYS non vérifiée ; il reste dans la VM et ne doit pas être utilisé comme artefact validé. Le script `execute-trial.ps1` est conservé pour transparence **et ne doit pas être relancé tel quel** : son appel natif sous `$ErrorActionPreference='Stop'` s'est interrompu après l'erreur, avant de créer le manifeste prévu. Le batch de référence ne bloque pas Release après un code négatif et ne constitue donc pas un lanceur fiable pour cette situation.

Les logs vides sont conservés intentionnellement. Le refus historique de l'autotest IPC SCM et celui du transfert d'archive du service n'ont été ni relancés ni contournés. Pas de signature, installation, chargement, changement de switch ou checkpoint dans cette intervention. Aucun résultat ne prouve le fonctionnement NDIS, QUIC ou Ethernet Windows. Le blocage technique à résoudre est la cause de l'échec de lancement Debug et un lanceur qui arrête strictement sur tout code non nul et enregistre les codes de chaque étape, dans une nouvelle campagne autorisée.
