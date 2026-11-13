# Phase 10 — compilation DATA_TRIAL sous EWDK (reprise contrôlée)

## Campagne actuelle `p10-final-ndis-dc0de1e-01`

Source WDK `dc0de1e69e95fc8dc6d0f27abf6ba6440fd468bf`, 324 fichiers vérifiés dans `KVP-WDK-BUILD-LAB`, EWDK Debug/Release x64 codes 0, zéro avertissement/erreur ; [SYS/PDB, manifestes et binlogs](../lab/evidence/phase10-realdata-trial/wdk-p10-final-ndis-dc0de1e-01/README.md). Gate et selftest code 0. Le [paquet INF/SYS/CAT](../lab/evidence/phase10-realdata-trial/package-p10-final-package-dc0de1e-01/README.md) a passé InfVerif et Inf2Cat ; SYS/CAT non signés hors Git. Aucun pilote installé ou chargé ; le datapath reste fermé.

## Campagne précédente `p10-final-ndis-79c9df3-01`

Source WDK `79c9df3a90017e0f535e7f2e7f1b59f3b8d6e60c`, 324 fichiers vérifiés dans `KVP-WDK-BUILD-LAB`, EWDK Debug/Release x64 codes 0, zéro avertissement/erreur ; [manifeste SYS/PDB et binlogs](../lab/evidence/phase10-realdata-trial/wdk-p10-final-ndis-79c9df3-01/README.md). Gate DATA_TRIAL code 0. Le [paquet INF/SYS/CAT](../lab/evidence/phase10-realdata-trial/package-p10-final-package-79c9df3-01/README.md) a passé InfVerif et Inf2Cat ; SYS/CAT non signés hors Git. Aucun pilote installé ou chargé. Ce build compile un pilote fail-closed et ne qualifie pas le tunnel.


## Campagne actuelle `p10-final-ndis-e2a8b1c-01`

Source WDK exacte `e2a8b1ca2bf6e6990bbb115c09fa864d57d8bcba`, 322 fichiers comparés dans `KVP-WDK-BUILD-LAB`, Debug/Release code 0, zéro avertissement/erreur, [SYS/PDB et binlogs](../lab/evidence/phase10-realdata-trial/wdk-p10-final-ndis-e2a8b1c-01/README.md). Gate DATA_TRIAL et selftest code 0. Le [paquet INF/SYS/CAT](../lab/evidence/phase10-realdata-trial/package-p10-final-package-e2a8b1c-01/README.md) a passé InfVerif et Inf2Cat ; SYS/CAT non signés, conservés hors Git. Aucune installation/charge. Les campagnes ci-dessous sont historiques.

## Campagne exacte du 3 novembre `p10-final-ndis-8fab717-01`

La source WDK `8fab7177f9d5d9b2f3990ca14fbd1e9cb2b98830` a été archivée et compilée dans KVP-WDK-BUILD-LAB par `scripts/Invoke-CurrentDataTrialBuild-LAB.ps1`. 321 fichiers ont été vérifiés ; Debug/Release x64 ont rendu 0 avec zéro avertissement/erreur. Les SYS/PDB restent hors Git ; [manifeste et empreintes](../lab/evidence/phase10-realdata-trial/wdk-p10-final-ndis-8fab717-01/README.md). Le gate DATA_TRIAL et son selftest rendent 0 pour cette révision.

`scripts/Invoke-CurrentTrialPackage-LAB.ps1` a assemblé l'INF, le SYS Release exact et un CAT **non signé** dans la VM WDK. InfVerif et Inf2Cat ont chacun rendu 0 ; [preuves du paquet](../lab/evidence/phase10-realdata-trial/package-p10-final-package-8fab717-01/README.md). La signature, l'installation et le chargement n'ont pas été tentés. Les sections suivantes décrivent des campagnes plus anciennes et ne doivent pas être appliquées à ce paquet sans révision des chemins et hashes.


## Campagne actuelle `p10-final-ndis-81d8a83-02`

La source pilote `81d8a83` a été compilée le 2 novembre 2026 dans
`KVP-WDK-BUILD-LAB`, avec Debug/Release DATA_TRIAL code 0, zéro avertissement
et zéro erreur. [Manifeste, journaux et SHA-256](../lab/evidence/phase10-realdata-trial/wdk-p10-final-ndis-81d8a83-02/README.md).
Le lanceur actuel est `scripts/Invoke-CurrentDataTrialBuild-LAB.ps1`, qui
archive le dernier commit de source WDK, vérifie l'isolation de la VM, compare
les 320 fichiers extraits puis appelle
`scripts/WDK-DataTrial-Run-Capture-LAB.cmd` séparément pour Debug et Release.
Les SYS/PDB sont copiés hors Git et comparés au manifeste invité. Le gate
DATA_TRIAL retourne code 0 pour cette source, mais ne qualifie ni admission,
ni installation, ni trafic NDIS. Les instructions `24a9b7e` qui suivent sont
conservées comme historique et ne doivent pas être rejouées sur cette source.

> **État au 2 novembre après `836686a` : cette procédure et ses chemins d'archive sont historiques pour `24a9b7e`.** Le build `wdk-24a9b7e-04` est acquis mais ne couvre pas la source pilote intégrée. Le gate de preuves retourne `STALE_FOR_CURRENT_SOURCES`/`MISSING_FOR_CURRENT_SOURCES`. Avant une nouvelle campagne, figer la révision finale du pilote, produire une archive Git exacte de cette révision, contrôler son SHA-256 dans la VM WDK et créer un RunId neuf. Ne remplacer aucun identifiant de source ou hash dans les preuves anciennes et ne pas relancer les scripts ci-dessous sur le dossier `24a9b7e`. Une compilation de la garde actuelle ne rendrait pas le tunnel fonctionnel : l'admission/lien restent à développer avant de choisir la révision finale.

> Mise à jour du 2 novembre 2026. Cette procédure remplace le lanceur incomplet de la première tentative. Elle suppose l'autorisation administrative déjà accordée pour la construction distante par PowerShell Direct dans la seule VM WDK. Une restriction explicite de sécurité prévaut toujours : ne jamais la contourner.

## Périmètre strict

- VM cible : `KVP-WDK-BUILD-LAB`, UUID Hyper-V `e44d8b9f-0649-47e4-be63-065f9a761631`, vSwitch `vSwitch-KVP-WDK-LAB` de type Private.
- Source pilote figée : `24a9b7edc05a940e98ee391de49fc18e88385564`.
- Archive de source déjà présente dans la VM : `C:\LAB_ONLY\LAB_ONLY-source-p10-linkwired-24a9b7e-01.zip`.
- SHA-256 **attendu** : `3CB10966358841865A96074CD99404203D0019311C1E3D84A40DAC4492DBB76B`.
- Sorties prévues : Debug + Release x64, `KvpLabDataCandidate=true`, `KvpLabRealDataTrial=true`, `SignMode=Off`.
- Aucun test d'installation, signature, désactivation de protections, réseau, pilote chargé ou action de production n'est autorisé par cette procédure.

## Diagnostic de la première tentative : NON VALIDÉE

Preuves historiques : `lab/evidence/phase10-realdata-trial/wdk-24a9b7e-remote-01/`.

- Debug a enregistré `-1` : `trial-Debug.log` et `trial-Debug.binlog` sont vides ; aucun SYS/PDB Debug.
- Le lanceur utilisait `if errorlevel 1`. Cette condition ne détecte pas `-1`. Release a donc été exécuté **par erreur**.
- Release a produit un journal positif, un SYS et un PDB non signés, mais **aucun fichier `trial-Release.exitcode`** : la campagne entière reste non qualifiée.
- L'exécution a mentionné un fichier occupé par un autre processus **sans nommer ce fichier**. Une inspection ultérieure, en lecture seule, n'a trouvé aucun MSBuild/CL/cmd de construction encore actif, et tous les journaux/runner de cette tentative étaient ouvrables en lecture exclusive. La cause historique du verrou est **inconnue**.
- Ne jamais réutiliser le dossier de l'essai incomplet ni ses SYS/PDB, et ne jamais supprimer ses preuves pour relancer.

## Fichiers de reprise contrôlée

Dans la branche `lab/p10-realdata-trial-01` :

- `scripts/Prepare-DataTrialRun-LAB.ps1` : **dans la VM WDK seulement** ; contrôle l'archive, vérifie les 297 fichiers de la nouvelle extraction par SHA-256 et refuse un dossier existant. Ne compile pas.
- `scripts/WDK-DataTrial-Run-LAB.cmd` : **dans la VM WDK seulement** ; initialise EWDK, compile séquentiellement les variantes Debug et Release, conserve les retours signés et les journaux, et interrompt sur tout code différent de `0`, y compris négatif.
- `scripts/Test-DataTrialRunner-Regression.ps1` : test local sans WDK des codes simulés `-1`, `1`, `0` et de l'absence de passage à Release en cas d'échec.
- `scripts/Test-DataTrialBuildEvidence.ps1` : vérification en lecture seule des preuves WDK importées et de la provenance des sources ; retour `2` attendu tant qu'aucune campagne DATA_TRIAL complète n'a été archivée.

Le nouveau lanceur utilise `/m:1 /nr:false` pour réduire la concurrence et désactiver la réutilisation des nœuds MSBuild. **Cela ne prouve pas que le conflit d'accès historique est résolu.**

## Procédure de la prochaine campagne

1. Depuis RDC-07, vérifier l'état Git de la branche et l'absence de changements aux fichiers du pilote. Ne pas écraser des modifications concurrentes.
2. Confirmer l'identité et l'isolation de la VM WDK, sa disponibilité et les permissions d'exécution du canal administratif prévu. Arrêter immédiatement en cas de refus de sécurité.
3. Transmettre les **deux scripts de reprise** dans cette VM par un mécanisme de transfert **déjà autorisé**. Ne pas utiliser une autre voie pour contourner un transfert refusé. Vérifier les SHA-256 des scripts côté RDC-07 et dans la VM.
4. Dans **PowerShell de la VM WDK**, lancer le prévol dans un dossier de campagne **neuf** :

```powershell
& 'C:\LAB_ONLY\Prepare-DataTrialRun-LAB.ps1' -RunId 'p10-datatrial-24a9b7e-02'
```

Le script refuse de modifier un répertoire existant. Il doit afficher `EXTRACTED_FILES_VERIFIED=297` et le hash d'archive attendu. S'il existe déjà `wdk-p10-datatrial-24a9b7e-02`, choisir un nouveau suffixe libre plutôt que le réutiliser.

5. Après prévol réussi et autorisation effective, toujours **dans la VM**, lancer :

```powershell
& 'C:\LAB_ONLY\WDK-DataTrial-Run-LAB.cmd' 'C:\LAB_ONLY\wdk-p10-datatrial-24a9b7e-02'
$LASTEXITCODE
```

Ce batch initialise EWDK 26100.6584 avec les scripts `D:\BuildEnv\`, effectue Debug en premier et n'entre dans Release que si Debug renvoie exactement `0` et produit SYS/PDB et journaux non vides.

6. Vérifier les codes `trial-setup-build.exitcode`, `trial-setup-vs.exitcode`, `trial-Debug.exitcode`, `trial-Release.exitcode` et les journaux `trial-Debug.log/.binlog`, `trial-Release.log/.binlog`. Exiger code `0` pour chaque étape, zéro erreur, et SYS/PDB Debug + Release dans `LAB_ONLY_DATA_TRIAL\bin\x64\<Configuration>`.
7. Relever les tailles et SHA-256 de l'archive, du lanceur, des journaux, SYS et PDB **dans la VM**, puis vérifier le transport des preuves vers RDC-07 avec SHA-256 indépendants. Conserver un manifeste qui lie explicitement toutes les preuves à `24a9b7e`.
8. Ne déclarer `DATA_TRIAL` qualifié pour la compilation **que** si le jeu est complet et que `Test-DataTrialBuildEvidence.ps1` valide un manifeste correspondant à cette révision. Un build réussi seul n'autorise aucune installation.

## Si l'erreur d'accès revient

Arrêter la campagne, sans lancer Release si Debug a échoué. Conserver les fichiers tels quels, le code signé, l'heure, les journaux et l'erreur brute. Identifier le fichier et le processus verrouilleur via diagnostic système **approuvé** avant une nouvelle tentative (par exemple outils d'observation déjà autorisés). Ne pas désactiver l'antivirus, la journalisation, les ACL ou les contrôles d'exécution. Ne pas réutiliser le même répertoire de campagne.

## Objectif réel de la phase 10

Un SYS/PDB DATA_TRIAL complet n'établit ni une liaison NDIS `Connected`, ni un paquet Windows transmis, ni un tunnel Ethernet A ↔ B. L'admission QUIC authentifiée, les workers TX/RX et le cycle Pause/Halt restent à qualifier **séparément**, uniquement dans les VM clientes isolées et avec retour arrière prévu.

Sources : `docs/REPRISE_AGENT_PHASE10.md`, preuves `p10-linkwired-24a9b7e-01` et `wdk-24a9b7e-remote-01`.
