# Compilation du candidat de données — LAB_ONLY

Cette procédure prépare une **compilation isolée**, sans installation, chargement, signature ou soumission. Elle ne modifie ni le projet WDK standard ni son INF. Le symbole `KVP_LAB_DATA_CANDIDATE` doit exister dans la révision figée et garder précisément les chemins que l'on veut compiler ; au relevé initial il n'était pas encore présent dans `windows/driver`. Une définition seule ne démontre pas l'activation effective du code. Ne pas lancer la compilation tant que les sources concernées évoluent.

## Isolation et injection

Dans la VM de construction déjà démarrée et identifiée, vérifier son UUID, son unique attache `Private` et Secure Boot. Archiver `windows/driver` depuis un commit Git figé, vérifier le SHA-256 de l'archive dans l'invité puis l'extraire dans un **nouveau** dossier `C:\LAB_ONLY\candidate-<run>\source`. Conserver commit, empreinte, chemins, outils et versions. Utiliser une autre extraction propre et d'autres dossiers de sortie pour la comparaison standard ; ne pas compiler deux variantes dans les mêmes répertoires intermédiaires.

Dans le seul dossier de ce run, créer `candidate.targets` :

```xml
<Project xmlns="http://schemas.microsoft.com/developer/msbuild/2003">
  <ItemDefinitionGroup>
    <ClCompile>
      <PreprocessorDefinitions>KVP_LAB_DATA_CANDIDATE=1;%(PreprocessorDefinitions)</PreprocessorDefinitions>
    </ClCompile>
  </ItemDefinitionGroup>
</Project>
```

Passer ce fichier exclusivement au processus MSBuild du candidat par `ForceImportBeforeCppTargets`. Microsoft documente ce [point d'extension C++](https://learn.microsoft.com/en-us/visualstudio/msbuild/customize-cpp-builds) et la [composition des métadonnées](https://learn.microsoft.com/en-us/visualstudio/msbuild/item-definitions). C'est une méthode préparée, **pas encore validée pour ce projet** : confirmer son ordre d'évaluation et la présence effective de `/D KVP_LAB_DATA_CANDIDATE=1` dans chaque invocation CL concernée. Si une unité définit ses propres métadonnées ou annule le symbole, corriger la méthode avant d'interpréter le résultat. Ne pas déposer ce fichier dans un répertoire `ImportBefore`, `Directory.Build.*` ou ailleurs où il serait automatiquement repris par les builds standard.

Après `SetupBuildEnv.cmd amd64` puis `SetupVSEnv.cmd`, dans le même `cmd.exe`, le principe des commandes à adapter aux chemins réels est :

```bat
msbuild "C:\LAB_ONLY\candidate-RUN\source\windows\driver\KermariaVpnLab.vcxproj" /t:Rebuild /p:Configuration=Debug /p:Platform=x64 /p:WindowsTargetPlatformVersion=10.0.26100.0 /p:SignMode=Off /p:ForceImportBeforeCppTargets="C:\LAB_ONLY\candidate-RUN\candidate.targets" /bl:"C:\LAB_ONLY\candidate-RUN\Debug.binlog" /v:normal
msbuild "C:\LAB_ONLY\candidate-RUN\source\windows\driver\KermariaVpnLab.vcxproj" /t:Rebuild /p:Configuration=Release /p:Platform=x64 /p:WindowsTargetPlatformVersion=10.0.26100.0 /p:SignMode=Off /p:ForceImportBeforeCppTargets="C:\LAB_ONLY\candidate-RUN\candidate.targets" /bl:"C:\LAB_ONLY\candidate-RUN\Release.binlog" /v:normal
```

Capturer séparément les sorties complètes et codes de retour, les hash SYS/PDB et l'empreinte de `candidate.targets`. Vérifier que les logs CL montrent le symbole et les unités concernées. Contrôler aussi le chemin réellement compilé dans les unités gardées, par prétraitement ou sonde de compilation dédiée, et l'absence de `/U` ou de `#undef` ultérieur : une option visible ne suffit pas à prouver la branche retenue. Le build standard séparé doit montrer l'absence de cette définition ; toute ambiguïté fait échouer la comparaison.

## Vérifications disponibles

- **WDK Debug et Release** : `/W4 /WX`, journaux et binlogs complets ; un mode échoué reste un échec même si l'autre réussit. Comparer les preuves à un build standard de la même source dans une extraction séparée.
- **InfVerif** : `/w /v` sur une copie de l'INF exact de cette source. Le résultat valide l'INF, pas la branche C ni le fonctionnement du SYS. Aucun CAT standard existant ne doit être associé au SYS candidat.
- **Code Analysis** : autre extraction et autres intermédiaires propres, même injection, `/p:RunCodeAnalysisOnce=True` et `/p:CodeAnalysisRuleSet="D:\Program Files\Windows Kits\10\CodeAnalysis\DriverRecommendedRules.ruleset"`. Confirmer `/analyze`, le jeu de règles, la définition et le XML agrégé ; archiver les diagnostics même en cas d'échec. Il ne prouve pas les courses noyau.
- **SDV / CodeQL** : SDV est absent de l'EWDK observé et la cible ne fait qu'émettre un avertissement ; voir [l'essai](../../lab/evidence/phase10c-sdv-f3945b9/README.md). CodeQL n'a pas été établi dans la VM. Aucun résultat de ces outils ne doit être inféré du build.
- **Paquet** : une éventuelle répétition Inf2Cat se fait dans un dossier candidat distinct, avec INF et SYS candidat vérifiés et catalogue marqué non signé. Ne pas réutiliser le CAT standard ; aucun résultat Inf2Cat ne démontre l'exécution Windows.

Conserver `LAB_ONLY` et l'identité précise de la variante dans les preuves et noms de dossiers ; une compilation candidate ne vaut ni autorisation ni qualification pour chargement. Les tests réels sur VM, signature et installation suivent les autorisations distinctes déjà fixées.
