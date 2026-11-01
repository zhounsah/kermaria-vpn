# Phase 10B — cinq essais Microsoft EWDK 26100, LAB_ONLY

Campagne du 1er novembre 2026, uniquement dans `KVP-WDK-BUILD-LAB` (Windows 11 build 26200, UUID `e44d8b9f-0649-47e4-be63-065f9a761631`, vSwitch `Private`, Secure Boot et vTPM conservés). Les archives `git archive` du seul dossier `windows/driver` ont été hachées sur le poste puis vérifiées dans l'invité avant extraction dans cinq nouveaux dossiers `C:\LAB_ONLY`. `SetupBuildEnv.cmd amd64` et `SetupVSEnv.cmd` ont été exécutés pour chaque build. Aucun ISO n'a été téléchargé ou haché, et aucun pilote n'a été installé ou chargé.

| Révision figée | Debug x64 | Release x64 | InfVerif `/w /v` | Observation |
|---|---:|---:|---:|---|
| [`a5315b9`](../phase9-wdk-runs/p10b-wdk-01/summary.json) | 0 | 0 | 0 | Identité MAC par clé PnP intégrée, code de contrôle pas encore inclus au projet. |
| [`4dadb82`](../phase9-wdk-runs/p10b-wdk-02/summary.json) | 1 | 1 | 0 | `C2088`, `C2172`, `C2440` : macro SDDL déjà typée passée à `RTL_CONSTANT_STRING`. Aucun SYS nouveau revendiqué. |
| [`cd07f3d`](../phase9-wdk-runs/p10b-wdk-03/summary.json) | 0 | 0 | 0 | Littéral SDDL corrigé, module de contrôle fermé compilé mais non enregistré. |
| [`edea667`](../phase9-wdk-runs/p10b-wdk-04/summary.json) | 0 | 0 | 0 | File TX avec génération de purge, modules SID service et capacités ajoutés. |
| [`dff4732`](../phase9-wdk-runs/p10b-wdk-05/summary.json) | **0** | **0** | **0** | Porte de données fermée ajoutée au projet ; **0 avertissement, 0 erreur** dans les deux builds, `INF is VALID`. |

Les versions finales mesurées sont EWDK `ge_release_svc_prod1.26100.6584`, SDK/WDK `10.0.26100.0`, MSVC `19.44.35209`, MSBuild `17.14.10.27608`. `cl /Bv` a affiché la version puis `D8003` car aucune source n'était fournie ; il s'agit de la sonde de version, pas du build. Le projet conserve `/W4 /WX` et `SignMode=Off`. Les [journaux Debug](../phase9-wdk-runs/p10b-wdk-05/Debug.log), [Release](../phase9-wdk-runs/p10b-wdk-05/Release.log) et [InfVerif](../phase9-wdk-runs/p10b-wdk-05/InfVerif-w.log) montrent la compilation et la validation finales ; les binlogs bruts restent hors Git.

Pour reproduire le dernier build **sans installer le pilote**, utiliser le [script d'invocation](../../../windows/driver/invoke-staged-ewdk-lab.ps1) avec une session WinRM et un `PSCredential` PowerShell Direct déjà autorisés, et un **nouvel** identifiant de run. L'archive finale est déjà dans l'invité ; son chemin et son empreinte sont fixés par le [manifeste](source-dff4732/source-manifest.txt). Exemple depuis le dépôt sur RDC-07, sans imprimer le secret :

```powershell
$credential = Import-Clixml -LiteralPath (Join-Path $env:LOCALAPPDATA 'KermariaVPN\KVPBuild.cred.xml')
.\windows\driver\invoke-staged-ewdk-lab.ps1 -GuestCredential $credential -RunId 'p10b-wdk-recheck-unique' -ArchivePath 'C:\LAB_ONLY\LAB_ONLY-source-dff4732-p10b05\sources-driver-dff4732.zip' -ArchiveSha256 '15994C9E5A9EA187560DDDE2B8C15AFF9A729B41A78F1833E5281168D4310266' -SourceCommit 'dff47323779fbabdde7f51145b91b6c35822a2eb'
```

## Artefacts du dernier build, dans la VM uniquement

Sous `C:\LAB_ONLY\wdk-p10b-wdk-05\source\windows\driver\x64` :

| Mode | SYS `KermariaVpnLabScaffold.sys` | PDB pilote `KermariaVpnLabScaffold.pdb` |
|---|---|---|
| Debug | 13 824 octets ; SHA-256 `B8ECB8A12A4EA1ABB722FB09E6A0157021F45C14739681B93953D32A3037C073` | 544 768 octets ; SHA-256 `E697C7E822F53106721CB47D70AC660A0F8C778E969A221075D4EDE46814AAE1` |
| Release | 13 824 octets ; SHA-256 `5B42D68BE39DD94514D26F5AC6D5312D3E0ADC8394D4001959F19D08EA46D6DA` | 544 768 octets ; SHA-256 `BCA87DF7F6DB011B185B1BAF95A440FD9E957CBE7500458C2370538B57EDB2AF` |

Le `vc143.pdb` de compilation est distinct du PDB du pilote ; ses chemins et empreintes sont dans le [résumé machine](../phase9-wdk-runs/p10b-wdk-05/summary.json). L'INF candidat de 1 332 octets est validé ; il référence exactement le nom SYS produit. [Inf2Cat sur le même build](../phase10b-packaging/inf2cat-dff4732/summary.json) a généré un CAT **non signé** dans un dossier de paquet séparé de l'invité. Aucun SYS ou CAT n'a été exporté vers l'hôte ; le refus d'accès à l'export SYS rencontré en phase 9 n'a pas été contourné.

Cette preuve porte sur la compilation et la signabilité du paquet. Le contrôle NDIS et la porte de données sont compilés mais ne sont pas raccordés aux callbacks ; l'enregistrement du contrôle n'est pas appelé, les IOCTL de données sont refusés, et aucun adaptateur ou tunnel Windows n'a été observé.
