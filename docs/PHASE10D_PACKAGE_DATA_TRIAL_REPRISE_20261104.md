# Phase 10D — paquet DATA_TRIAL de reprise du 4 novembre 2026

**Décision : GO limité pour la génération et les contrôles statiques du paquet LAB_ONLY non signé ; NO-GO pour installation, chargement, distribution et qualification Windows.** Aucun pilote installé, retiré, chargé ou signé ; aucune modification d'interface, switch, checkpoint ou politique de sécurité. Aucun test de trafic ou de comportement NDIS réel n'est revendiqué.

## Source et provenance

Worktree isolé `codex/p10-reprise-package-20261104`, base `38cc22ef86102ddad68331daf41a4589a451375f`. `git diff --quiet 70b1710 38cc22e -- windows/driver windows/client/Kermaria.Agent` retourne 0 : les arbres de ces deux chemins sont identiques, sans affirmer que l'ensemble du dépôt l'est. La compilation du SYS a été effectuée sur `70b1710db041ce7cc23ac3cbcc5b97ef70d6fa1a` ; elle n'est pas une compilation du commit complet `38cc22e`. La preuve [WDK précédente](../lab/evidence/phase10-realdata-trial/wdk-exact-70b1710-20261104-01/README.md) attribue 332 fichiers vérifiés à l'archive SHA-256 `92853A5226A1C128070EA47F52950B30BDC66345B1F2CA192E98A245D75C9051`.

Les étapes natives SetupBuildEnv, SetupVSEnv et MSBuild Debug et Release ont chacune leur code 0 ; le **code global du batch reste inconnu**. Aucune nouvelle compilation ici. Le SYS Release existant dans `C:\LAB_ONLY\wdk-exact-70b1710-20261104-01\source\windows\driver\LAB_ONLY_DATA_TRIAL\bin\x64\Release` a été relu et recopié après vérification du SHA-256. Le modèle INX de cette même source extrait est identique par SHA-256 à celui de la base Git, puis copié sans modification comme INF. Le PDB et les binlogs restent hors Git ; aucun secret n'a été collecté.

## Paquet et preuves

Le paquet est conservé dans la VM WDK `KVP-WDK-BUILD-LAB`, UUID `e44d8b9f-0649-47e4-be63-065f9a761631`, sous `C:\LAB_ONLY\reprise-package-20261104`. La collecte du 4 novembre à 06:12–06:13 UTC et les commandes sont archivées dans [les preuves](../lab/evidence/phase10-realdata-trial/reprise-package-20261104/).

| Fichier | Octets | SHA-256 | Signature |
| --- | ---: | --- | --- |
| `KermariaVpnLabDataTrial.inf` | 1 414 | `1A9D9C37F60D5677C9468BF9AC6E0117EEF9E7FD25528BEA2FE23D05279EADE1` | couvert par catalogue non signé |
| `KermariaVpnLabDataTrial.sys` | 73 216 | `99BA3F191D22E902A649D56FBB47F3EB6626CA6337A6B91FEC60513BCC97E267` | `NotSigned` |
| `kermariavpnlabdatatrial.cat` | 1 285 | `BF64E94E198770FDC9FC4377F516669EDD53B56BCE38084680C3455751BF9FD4` | `NotSigned` |

InfVerif `/w /v` : code 0, INF valide. Inf2Cat `/nocat` puis génération `/os:10_GE_X64,Server2025_X64` : codes 0 et aucune erreur ni avertissement. `dumpbin /headers` : code 0, `8664 machine (x64)`, PE32+, sous-système Native. Versions et sorties natives figurent dans [result.json](../lab/evidence/phase10-realdata-trial/reprise-package-20261104/result.json). L'INF déclare `NTamd64.10.0...25319`, `ROOT\KERMARIAVPNLAB`, le SYS et le CAT ci-dessus.

`certutil -dump` retourne 0 et montre des entrées pour l'INF et le SYS ; SignTool `/kp /c` retrouve chacun dans ce catalogue, mais retourne **1** pour chacun, comme la vérification `/kp` du CAT, avec `No signature found`. Le message de SignTool « File is signed in catalog » ne signifie pas que le catalogue possède une signature valide. Les identifiants de hachage PE du catalogue sont distincts du SHA-256 brut du SYS. Voir [catalog-verification.json](../lab/evidence/phase10-realdata-trial/reprise-package-20261104/catalog-verification.json). La correspondance de contenu observée ne valide ni la confiance ni la signature noyau.

## Cibles et gate de confiance

Inf2Cat accepte les deux identifiants cibles demandés et le catalogue mentionne 24H2 x64 côté client et serveur ; cela ne démontre ni la compatibilité effective de Windows 11 ou Server 2025, ni HVCI, Secure Boot, HLK ou l'acceptation à l'installation. Il faut vérifier l'édition, le build et la politique de chaque VM cible. La voie de signature et de qualification dépend de la cible ; les exigences de soumission Windows Server doivent être vérifiées avec la documentation Microsoft et le programme matériel applicables. Une signature Authenticode PowerShell ne suffit pas à établir l'acceptation d'un pilote noyau.

Une tentative de signature antérieure a été refusée par un contrôle de sécurité selon le [prévol du 3 novembre](../lab/evidence/phase10-realdata-trial/ndis-qual-readonly-20261103.md) ; son motif détaillé n'est pas connu. Aucune nouvelle tentative ni autre voie de contournement. L'administrateur doit d'abord obtenir une procédure de signature autorisée et adaptée à la cible, puis faire vérifier le CAT retourné, sa chaîne, les références INF/SYS et les hashes dans le contexte cible. Toute signature modifie le CAT et impose de nouvelles empreintes. L'installation et le chargement exigent en outre autorisation distincte et retour arrière validé sur VM jetable. Les gates 10D QUIC et 10E restent NO-GO.
