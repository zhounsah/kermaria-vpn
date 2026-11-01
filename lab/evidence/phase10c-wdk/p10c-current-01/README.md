# Compilation WDK de la phase 10 en cours — LAB_ONLY

Sources figées : `eac06b1ae050afc4f9f391c10ec5bcb82284253f`. Archive Git `windows/driver` : SHA-256 `C0FACBA30B3751730773A47C1BDC9249B649D588769FEA7DDB603ABEFE3D2978`. Exécution dans la VM de construction déjà démarrée `KVP-WDK-BUILD-LAB`, UUID Hyper-V `e44d8b9f-0649-47e4-be63-065f9a761631`, Windows 11 build 26200. Le relais SRV-01 n'a reçu aucun fichier de staging : sources et preuves ont transité en mémoire. Le script a vérifié le vSwitch `Private` et Secure Boot actif avant le build.

| Vérification | Résultat | Preuve |
|---|---|---|
| EWDK SetupBuildEnv et SetupVSEnv | codes 0 | `setup-build-env.exitcode`, `setup-vs.exitcode` |
| MSBuild Debug x64, `/W4 /WX`, `SignMode=Off` | code 0, 0 avertissement, 0 erreur | `Debug.log`, `Debug.binlog`, `Debug.exitcode` |
| MSBuild Release x64, mêmes sources | code 0, 0 avertissement, 0 erreur | `Release.log`, `Release.binlog`, `Release.exitcode` |
| InfVerif `/w /v` sur l'INF candidat | code 0, `INF is VALID` | `InfVerif-w.log`, `InfVerif-w.exitcode` |

`summary.json` donne les versions d'environnement, les tailles et empreintes SHA-256 des SYS/PDB dans l'invité. Les binaires SYS/PDB n'ont pas été exportés ni signés. Aucun CAT nouveau, chargement, installation, carte PnP ou essai réseau Windows n'a été effectué. Cette compilation ne valide ni la sécurité de CREATE/IOCTL ni le fonctionnement du tunnel.
