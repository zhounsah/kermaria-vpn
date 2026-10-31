# Phase 9 — compilations Microsoft EWDK réelles dans la VM `LAB_ONLY`

Campagne du 31 octobre 2026 dans `KVP-WDK-BUILD-LAB` (UUID Hyper-V `e44d8b9f-0649-47e4-be63-065f9a761631`, Windows 11 Professionnel build `26200`). La connexion PowerShell Direct a été authentifiée au moyen du `PSCredential` DPAPI fourni pour le compte courant, sans afficher ni archiver le secret. Côté hôte, la VM en marche et son unique carte sur `vSwitch-KVP-WDK-LAB` de type `Private` ont été vérifiées. L'UUID retourné par `Win32_ComputerSystemProduct` dans l'invité diffère de l'UUID Hyper-V ; il n'a pas été utilisé pour identifier la cible.

L'archive de sources est vérifiée par SHA-256 **dans l'invité** avant extraction. Le batch utilise le `SetupBuildEnv.cmd amd64` de l'EWDK 26100 et `SetupVSEnv.cmd`, puis MSBuild Debug et Release x64 avec `/W4 /WX` conservés. L'INF candidat est une copie `.inf` du fichier INX, vérifiée séparément avec InfVerif `/w /v`. Aucune installation, aucun changement de Secure Boot/HVCI, aucun accès Internet ajouté et aucun hash d'ISO.

## Versions réellement relevées

| Outil | Version ou chemin constaté |
|---|---|
| EWDK | `BuildLab=ge_release_svc_prod1.26100.6584` dans `SetupBuildEnv.cmd` ; initialisation x64 réussie dans les quatre essais. |
| SDK/WDK | Répertoires `Include` et `Lib` `10.0.26100.0` ; `WindowsSdkDir=D:\Program Files\Windows Kits\10\`. Le numéro du dossier seul n'est pas la version de tous les binaires. |
| MSVC | `cl /Bv` : compilateur `19.44.35209` x64 ; `cl.exe` version fichier `19.44.35209.0`, outils MSVC sous `14.44.35207`. |
| MSBuild | `17.14.10.27608` exécuté depuis l'EWDK. |
| InfVerif | Fichier `10.0.26100.6584 (WinBuild.160101.0800)` ; `/w /v` exécuté. |

Les sorties d'outils sont dans chaque dossier d'essai (`cl-version.txt`, `msbuild-version.txt`, `setup-build-env.log`, `ewdk-environment.txt`).

## Diagnostics et corrections

| Essai et sources | Debug x64 | Release x64 | InfVerif `/w /v` | Diagnostic décisif |
|---|---:|---:|---:|---|
| [1 — `79cbd98`](p9-first-wdk-01/summary.json) | 1 | 1 | 1627 | `C4201` dans `ndis.h` traité en erreur par `/WX` ; INF `ERROR(1199)` pour DIRID 13 sans TargetOSVersion. |
| [2 — `e0de82b`](p9-wdk-fix-02/summary.json) | 1 | 1 | **0** | Inclusion NDIS encadrée, INF **VALID** ; quatre avertissements `C4057` sur types de compteurs OID dans `ndis_skeleton.c`. |
| [3 — `75797cf`](p9-wdk-fix-03/summary.json) | 1 | 1 | **0** | Compilation et liaison réussies, puis échec de la cible automatique `TestSign` : SignTool demande `/fd`. `RemoveUnsignedOutput` a supprimé SYS et PDB du pilote. |
| [4 — `3875a5c`](p9-wdk-signoff-04/summary.json) | **0** | **0** | **0** | `SignMode=Off` dans le projet et la commande MSBuild ; **0 avertissement, 0 erreur** dans chaque build, INF **VALID**. |

Les corrections ont été ciblées : suppression de `C4201` uniquement pendant l'inclusion de l'en-tête WDK, décoration INF `NTamd64.10.0...25319`, types `UINT *` conformes aux champs NDIS pour les compteurs OID, puis désactivation explicite de la **signature automatique du build**. `/WX` n'a pas été retiré. Les journaux [Debug](p9-wdk-signoff-04/Debug.log), [Release](p9-wdk-signoff-04/Release.log) et [InfVerif](p9-wdk-signoff-04/InfVerif-w.log) finaux montrent les résultats ; les essais antérieurs gardent leurs propres journaux et codes de sortie. Les copies textuelles destinées à Git ont seulement leurs espaces finaux normalisés par [ce script](normalize_text_evidence.py) ; les INF candidats ont été restaurés octet pour octet depuis les archives source. Les originaux et binlogs MSBuild bruts restent dans l'invité ; les binlogs sont aussi dans la copie locale de preuve, non ajoutés à Git tant que leur contenu environnemental n'est pas revu.

## Artefacts du quatrième essai

Les fichiers suivants existent **dans l'invité**, sous `C:\LAB_ONLY\wdk-p9-wdk-signoff-04` ; leur chemin, taille et SHA-256 ont été lus dans la VM par le script de preuve. Voir [summary.json](p9-wdk-signoff-04/summary.json) et le [relevé complémentaire des versions et signatures](p9-wdk-signoff-04/artifact-verification.txt).

| Fichier | Taille | SHA-256 |
|---|---:|---|
| `source\windows\driver\x64\Debug\KermariaVpnLabScaffold.sys` | 8 704 octets | `BD494D2D3A5F106D06B03A3D6B9A39EA20408414E577DB89DFBD6420FD5FC467` |
| `source\windows\driver\x64\Debug\KermariaVpnLabScaffold.pdb` | 462 848 octets | `169FA6632E0D24C4A87E280F40C2924862F5F1FCE67697F96E87BF2A057A50BA` |
| `source\windows\driver\x64\Release\KermariaVpnLabScaffold.sys` | 8 704 octets | `2EA821C5B15BE11E6A7940A7BD51DBD828EA603264B00172ABE11655F88DD03E` |
| `source\windows\driver\x64\Release\KermariaVpnLabScaffold.pdb` | 462 848 octets | `32FD7F76234786601B850E6DAD578994F4099F3D541E7897D9CF9456E77AF921` |
| `KermariaVpnLab-candidate.inf` | 1 332 octets | `FFAEB053653830B728EEDE53E941E1ACDEA5C7EEF25263AB4F0A93EF9108E5E5` |

Le build crée aussi `vc143.pdb` de compilation dans chacun des répertoires Debug et Release (208 896 octets chacun), distingués des deux PDB du pilote dans `summary.json`. **Aucun CAT** n'a été généré. `Get-AuthenticodeSignature` dans la VM retourne `NotSigned` pour les deux SYS. Ce résultat est attendu avec `SignMode=Off` : le paquet n'est pas installable sous les protections conservées.

La collecte texte et des binlogs vers le dépôt a réussi. Une tentative distincte d'export des SYS/PDB vers le dossier de transit de l'hôte a renvoyé **« accès refusé »** pour `Release-KermariaVpnLabScaffold.sys` ; les copies partielles de SYS sur l'hôte ne sont pas lisibles. Aucune autre méthode d'export des binaires n'a été tentée après ce refus. Les originaux restent dans la VM et sont vérifiables par leurs empreintes ci-dessus.

**Limite fonctionnelle :** le miniport compilé reste un squelette `LAB_ONLY` dont `KvpInitialize` échoue volontairement. Aucune carte virtuelle Windows n'a été créée, aucun service SCM ni chemin TX/RX Windows n'a été testé et aucun pilote n'a été chargé. La signature, le catalogue, les essais HVCI/HLK et la recette Ethernet de phase 10 restent ouverts et soumis aux gates prévues.

**Non-régression après intégration, 1er novembre 2026 :** [test Rust du workspace](rust-tests-final.txt) sous WSL2 avec cache Cargo local et cible Linux : **77 tests réussis, 0 échec, 2 bancs ignorés**. Les 12 bancs C avec stubs ont également réussi après les corrections OID ; les tests .NET agent/API et 9 tests Web ainsi que le build Web ont été exécutés sur les changements correspondants (voir [journaux préparatoires](../phase9-build-prep/README.md)). Le code Rust n'a pas changé pendant les corrections WDK. Aucun de ces tests ne démontre un adaptateur ou un ping Windows.
