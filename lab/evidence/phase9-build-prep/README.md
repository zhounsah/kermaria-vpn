# Préparation du build EWDK 26100 — `LAB_ONLY`

Ce dossier retrace la préparation **avant** la première exécution. Les commandes ont depuis été lancées dans la VM : voir les [quatre campagnes WDK et le build final réussi](../phase9-wdk-runs/README.md). Le commit de départ était `67bc10c`. Aucun pilote installé, aucune signature ni CAT généré, aucun téléchargement ou hash ISO.

## Lecture seule du média EWDK

Sur SRV-01, `Get-DiskImage` a confirmé que l'ISO EWDK déjà montée était accessible en `J:` ; aucune nouvelle opération de montage n'a eu lieu. `J:\LaunchBuildEnv.cmd` contient `@%comspec% /k "%~dp0BuildEnv\SetupBuildEnv.cmd %*"` : un `call` dans un batch non interactif ouvrirait un autre `cmd /k` et ne rendrait pas la main. `J:\BuildEnv\SetupBuildEnv.cmd` indique `BuildLab=ge_release_svc_prod1.26100.6584`, `Version_Number=10.0.26100.0` et accepte l'argument `amd64` pour la plateforme x64. `J:\BuildEnv\SetupVSEnv.cmd`, MSBuild sous `Program Files\Microsoft Visual Studio\2022\BuildTools\MSBuild\Current\Bin` et InfVerif sous `Program Files\Windows Kits\10\Tools\10.0.26100.0\x64` sont présents. Ces lectures **ne mesurent pas leurs versions exécutées ni leur fonctionnement dans l'invité**. Le DVD invité était auparavant visible en `D:` dans l'Explorateur.

## Artefacts préparés et tests locaux

- [Procédure et commandes](../../../docs/roadmap/PHASE09-COMMANDES-EWDK-26100.md).
- [Script invité](../../../windows/driver/run-staged-ewdk-lab.ps1) : vérifie le SHA-256 de la seule archive source déjà déposée ; extrait dans un nouveau dossier ; initialise `SetupBuildEnv.cmd amd64` puis `SetupVSEnv.cmd` dans le même processus ; lance MSBuild Debug et Release x64 et InfVerif `/w /v` ; garde codes de sortie, logs, binlogs et inventaire d'artefacts. Aucun Inf2Cat, signature ou installation.
- [Orchestrateur PowerShell Direct](../../../windows/driver/invoke-staged-ewdk-lab.ps1) : exige un `PSCredential` DPAPI existant, vérifie l'UUID de la VM, son état et le vSwitch `Private`, puis rapatrie les preuves sans recopier les sources. La connexion et les builds ont ensuite été exécutés dans la campagne liée ci-dessus.
- [Contrôle statique PowerShell 5.1](static-test.txt) : analyse syntaxique des deux scripts, substitutions du batch, ordre Debug→Release→InfVerif, absence de commandes de chargement/signature et refus de RDC-07 avant création d'un dossier. Réussi. Il ne valide ni WDK ni accès invité.

L'INX a depuis été validé par InfVerif, et le miniport reste **non initialisable**. `Debug.log`, `Release.log`, `InfVerif-w.log`, binlogs, SYS/PDB et codes de sortie sont classés selon les résultats réels dans le dossier WDK lié ci-dessus. Les binlogs restent hors Git tant que leur contenu environnemental n'est pas revu.
