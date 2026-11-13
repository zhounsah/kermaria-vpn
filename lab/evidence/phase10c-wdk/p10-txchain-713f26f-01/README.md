# Phase 10 - EWDK standard/candidat de la file TX renforcee (LAB_ONLY)

## Source exacte
- Git HEAD de l archive WDK : `713f26f2904e96b338ed7c3c75ba9d95e984db1d`.
- Archive source SHA-256 relevee dans la VM EWDK : `8F22B3A1F5730415D17EB03396DCAC4A0FEED53A9E3FC566732061C6A2EAECD3`.
- VM de compilation `KVP-WDK-BUILD-LAB` (UUID e44d8b9f-0649-47e4-be63-065f9a761631), sans carte externe ni reseau HOME.BZH.
- Environnement Microsoft EWDK standard avec signature Off, aucune installation tentee.

## Resultats CONFIRMES dans l invite EWDK (lecture seule)
- `DebugExitCode=0`, `ReleaseExitCode=0`, `CandidateDebugExitCode=0`, `CandidateReleaseExitCode=0`.
- Batch, preparation EWDK et initialisation VS : codes 0.
- Quatre journaux de build ont chacun confirme generation reussie, **0 avertissement et 0 erreur**.
- `InfVerifWExitCode=0` ; journal INF : `INF is VALID`.
- INF inchange, SHA-256 `97292846EDB5488E26E94E5AADAC8B85B7BE3F860483042F19FE94862DCD0215`.
- Candidat Debug SYS : 50176 octets, SHA256 `577AA5BE6D205A182A2F0EE898FF5132FFF9398131D0038A46076A44DACD8D03`.
- Candidat Release SYS : 50176 octets, SHA256 `7303C3C1E3D321BB47C04C302DB680281547D32C87D442B55FA733E5A8C0A58A`.
- Aucune variante compilee avec `KvpLabRealDataTrial=true` : elle reste **non construite et non qualifiee**.

## Etat PARTIEL des fichiers de preuve locaux
- Le script d invocation a atteint la limite de sa session PowerShell distante (code 124 au niveau du relais) PENDANT la recuperation des artefacts.
- La compilation des quatre modes et InfVerif avait pourtant termine : summary.json de la VM et journaux verifieres en lecture seule apres le timeout.
- Seuls les fichiers suivants ont ete transferes dans le depot local : batch-console.log, candidate-Debug.binlog, candidate-Debug.exitcode.
- SHA256 compares directement RDC-07/VM : `batch-console.log` 5524C13F55B8345C3E9F28E01999BB81C47BCCEE735D08961BDD064B096AC504.
- `candidate-Debug.binlog` 99994BDF4B75FF508CFE90A4EDC2C96CA354555C3038F5895FF34C2E2DF7C3C9.
- `candidate-Debug.exitcode` 9ACA8DFCE962538FB8131D73F84CADA05E4DC79F5A0D3612C511B1150F3E33E2.
- Les fichiers manquants sont presents dans `C:\LAB_ONLY\wdk-p10-txchain-713f26f-01` dans la VM EWDK. La tentative de recuperation additionnelle a donne une sortie vide et aucune copie. Ne pas declarer les fichiers archives localement.
- `observed-summary.json` reconstruit les seuls champs verifiees dans l invite ; ce n est PAS une copie brute du `summary.json` de la VM.

## Portee exacte
- La source C modifiee comprend le correctif `KvpNdisQueuePushNbl` du commit code 269bc86, qui ajoute revalidation du compte, de la longueur et publication atomique TX.
- Les tests GCC/ASan/UBSan du modele sont archivees separement sous `lab/evidence/phase10-realdata-trial/tx-chain-269bc86/`.
- Ces builds Microsoft WDK PROUVENT la compilation standard/candidat de la source exacte, pas l installation de DATA_TRIAL, ni un Driver Verifier, ni ARP/ICMP via miniport Windows.
- Ne pas signer ou installer les SYS de la campagne sans procedure de validation, rollback et qualification active. Aucun changement sur la production HOME.BZH.
