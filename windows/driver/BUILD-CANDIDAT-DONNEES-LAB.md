# Compilation du candidat de données — LAB_ONLY

Le projet WDK fournit une variante explicite `/p:KvpLabDataCandidate=true` : elle définit `KVP_LAB_DATA_CANDIDATE=1` et produit `KermariaVpnLabDataCandidate.sys`. La variante standard conserve `KermariaVpnLabScaffold.sys`. L'INF standard référence exclusivement ce dernier nom. La propriété ne doit être transmise qu'au build de laboratoire ; elle ne constitue aucune autorisation d'installation ou de chargement.

Dans la VM de construction déjà démarrée et identifiée, vérifier UUID, attache `Private` et Secure Boot. Archiver `windows/driver` depuis un commit Git figé, vérifier le SHA-256 de l'archive dans l'invité puis l'extraire dans **deux nouveaux dossiers distincts** `C:\LAB_ONLY\candidate-<run>\source` et `C:\LAB_ONLY\standard-<run>\source`. Conserver commit, empreinte, outils, versions et commandes. Chaque extraction a ses propres répertoires intermédiaires et de sortie : aucun objet ou SYS n'est partagé entre variantes.

Après `SetupBuildEnv.cmd amd64` et `SetupVSEnv.cmd` dans le même `cmd.exe`, exécuter Debug et Release pour chacune des deux extractions ; les chemins et noms de run ci-dessous sont à remplacer :

```bat
msbuild "C:\LAB_ONLY\candidate-RUN\source\windows\driver\KermariaVpnLab.vcxproj" /t:Rebuild /p:Configuration=Debug /p:Platform=x64 /p:WindowsTargetPlatformVersion=10.0.26100.0 /p:SignMode=Off /p:KvpLabDataCandidate=true /bl:"C:\LAB_ONLY\candidate-RUN\Debug.binlog" /v:normal
msbuild "C:\LAB_ONLY\candidate-RUN\source\windows\driver\KermariaVpnLab.vcxproj" /t:Rebuild /p:Configuration=Release /p:Platform=x64 /p:WindowsTargetPlatformVersion=10.0.26100.0 /p:SignMode=Off /p:KvpLabDataCandidate=true /bl:"C:\LAB_ONLY\candidate-RUN\Release.binlog" /v:normal
msbuild "C:\LAB_ONLY\standard-RUN\source\windows\driver\KermariaVpnLab.vcxproj" /t:Rebuild /p:Configuration=Debug /p:Platform=x64 /p:WindowsTargetPlatformVersion=10.0.26100.0 /p:SignMode=Off /bl:"C:\LAB_ONLY\standard-RUN\Debug.binlog" /v:normal
msbuild "C:\LAB_ONLY\standard-RUN\source\windows\driver\KermariaVpnLab.vcxproj" /t:Rebuild /p:Configuration=Release /p:Platform=x64 /p:WindowsTargetPlatformVersion=10.0.26100.0 /p:SignMode=Off /bl:"C:\LAB_ONLY\standard-RUN\Release.binlog" /v:normal
```

Conserver les sorties et codes de retour indépendants, les noms exacts et SHA-256 des SYS/PDB. Vérifier dans chaque log CL candidat la présence de `/D KVP_LAB_DATA_CANDIDATE=1` et son absence dans les logs standard ; vérifier également les noms de SYS produits par configuration, l'absence du SYS candidat dans la sortie standard et l'absence du SYS standard dans la sortie candidate. Une sonde de prétraitement ou compilation des unités concernées doit confirmer la branche effectivement retenue ; l'option CL seule n'en prouve pas le comportement. Une erreur ou un avertissement `/WX` dans une configuration ne doit pas être masqué par les autres résultats.

Exécuter InfVerif `/w /v` **séparément sur la copie de l'INF standard** de la même source, conserver son résultat et son SHA-256. Il vérifie cet INF, pas le binaire candidat. Ne pas produire de CAT ou CAB installable candidat, ni associer le CAT standard au SYS candidat. Le [script de cohérence du paquet](package/tester-coherence-lab.ps1) demeure limité au paquet standard.

Code Analysis peut être exécuté dans une troisième extraction propre avec la même propriété candidate, `/p:RunCodeAnalysisOnce=True` et `/p:CodeAnalysisRuleSet="D:\Program Files\Windows Kits\10\CodeAnalysis\DriverRecommendedRules.ruleset"`. Confirmer le symbole, le jeu de règles, les unités et le XML agrégé ; archiver tous les diagnostics. SDV est absent de l'EWDK observé et sa cible émet uniquement un avertissement ; voir [l'essai](../../lab/evidence/phase10c-sdv-f3945b9/README.md). CodeQL n'a pas été établi dans la VM. Aucun résultat de ces outils ne doit être déduit d'un build.

Les builds et analyses ne démontrent ni durée de vie sûre en noyau ni échange Ethernet Windows. Le candidat reste `LAB_ONLY` ; aucun pilote n'est signé, soumis, installé ou chargé par cette procédure.
