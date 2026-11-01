# Phase 10B — quatre essais Microsoft EWDK 26100, LAB_ONLY

Campagne du 1er novembre 2026, uniquement dans `KVP-WDK-BUILD-LAB` (Windows 11 build 26200, UUID `e44d8b9f-0649-47e4-be63-065f9a761631`, vSwitch `Private`, Secure Boot et vTPM conservés). Les archives `git archive` du seul dossier `windows/driver` ont été hachées sur le poste puis vérifiées dans l'invité avant extraction dans quatre nouveaux dossiers `C:\LAB_ONLY`. `SetupBuildEnv.cmd amd64` et `SetupVSEnv.cmd` ont été exécutés pour chaque build. Aucun ISO n'a été téléchargé ou haché, et aucun pilote n'a été installé ou chargé.

| Révision figée | Debug x64 | Release x64 | InfVerif `/w /v` | Observation |
|---|---:|---:|---:|---|
| [`a5315b9`](../phase9-wdk-runs/p10b-wdk-01/summary.json) | 0 | 0 | 0 | Identité MAC par clé PnP intégrée, code de contrôle pas encore inclus au projet. |
| [`4dadb82`](../phase9-wdk-runs/p10b-wdk-02/summary.json) | 1 | 1 | 0 | `C2088`, `C2172`, `C2440` : macro SDDL déjà typée passée à `RTL_CONSTANT_STRING`. Aucun SYS nouveau revendiqué. |
| [`cd07f3d`](../phase9-wdk-runs/p10b-wdk-03/summary.json) | 0 | 0 | 0 | Littéral SDDL corrigé, module de contrôle fermé compilé mais non enregistré. |
| [`edea667`](../phase9-wdk-runs/p10b-wdk-04/summary.json) | **0** | **0** | **0** | File TX avec génération de purge, modules SID service et capacités ajoutés ; **0 avertissement, 0 erreur** dans les deux builds, `INF is VALID`. |

Les versions finales mesurées sont EWDK `ge_release_svc_prod1.26100.6584`, SDK/WDK `10.0.26100.0`, MSVC `19.44.35209`, MSBuild `17.14.10.27608`. `cl /Bv` a affiché la version puis `D8003` car aucune source n'était fournie ; il s'agit de la sonde de version, pas du build. Le projet conserve `/W4 /WX` et `SignMode=Off`. Les [journaux Debug](../phase9-wdk-runs/p10b-wdk-04/Debug.log), [Release](../phase9-wdk-runs/p10b-wdk-04/Release.log) et [InfVerif](../phase9-wdk-runs/p10b-wdk-04/InfVerif-w.log) montrent la compilation et la validation finales ; les binlogs bruts restent hors Git.

Pour reproduire le dernier build **sans installer le pilote**, utiliser le [script d'invocation](../../../windows/driver/invoke-staged-ewdk-lab.ps1) avec une session WinRM et un `PSCredential` PowerShell Direct déjà autorisés, et un **nouvel** identifiant de run. L'archive finale est déjà dans l'invité ; son chemin et son empreinte sont fixés par le [manifeste](source-edea667/source-manifest.txt). Exemple depuis le dépôt sur RDC-07, sans imprimer le secret :

```powershell
$credential = Import-Clixml -LiteralPath (Join-Path $env:LOCALAPPDATA 'KermariaVPN\KVPBuild.cred.xml')
.\windows\driver\invoke-staged-ewdk-lab.ps1 -GuestCredential $credential -RunId 'p10b-wdk-recheck-unique' -ArchivePath 'C:\LAB_ONLY\LAB_ONLY-source-edea667-p10b04\sources-driver-edea667.zip' -ArchiveSha256 '26DB3336D34799430DEE5DB27F91143B67C1D002127EFE3C85D6E267BF3849CE' -SourceCommit 'edea667a378f142c624016a16a681f2ff93947b4'
```

## Artefacts du dernier build, dans la VM uniquement

Sous `C:\LAB_ONLY\wdk-p10b-wdk-04\source\windows\driver\x64` :

| Mode | SYS `KermariaVpnLabScaffold.sys` | PDB pilote `KermariaVpnLabScaffold.pdb` |
|---|---|---|
| Debug | 13 824 octets ; SHA-256 `7D69E9C68871324255953CF7CE4A4BEAA304E91360DAE302B41869F97A9A8CC1` | 536 576 octets ; SHA-256 `911FE212FA78F9F98907522CCAC1109536F2FB4EF77303F2C53673101349E535` |
| Release | 13 824 octets ; SHA-256 `425347639B7631CCCF0953E2A8B93D85DC2BE9F8D3379609E7F84B40336AA2D7` | 536 576 octets ; SHA-256 `D5C1F487263892D1A6B74767F1CE88316FD2C88E1B7C34E6E2D2426638088D88` |

Le `vc143.pdb` de compilation est distinct du PDB du pilote ; ses chemins et empreintes sont dans le [résumé machine](../phase9-wdk-runs/p10b-wdk-04/summary.json). L'INF candidat de 1 332 octets est validé ; il référence exactement le nom SYS produit. [Inf2Cat sur le même build](../phase10b-packaging/inf2cat-edea667/summary.json) a généré un CAT **non signé** dans un dossier de paquet séparé de l'invité. Aucun SYS ou CAT n'a été exporté vers l'hôte ; le refus d'accès à l'export SYS rencontré en phase 9 n'a pas été contourné.

Cette preuve porte sur la compilation et la signabilité du paquet. Le contrôle NDIS est compilé mais son enregistrement n'est pas appelé, ses IOCTL de données sont refusés, et aucun adaptateur ou tunnel Windows n'a été observé.
