# Builds candidat et standard — `792a37b` — LAB_ONLY

Le 1er novembre 2026, le commit `792a37b1ba8625d9f1cb6013bd873b3f469b39bb` a été compilé dans la VM de construction `KVP-WDK-BUILD-LAB`, UUID `e44d8b9f-0649-47e4-be63-065f9a761631`. La même archive Git, vérifiée dans l'invité avec SHA-256 `6C1D6F987FDC346E75FB68EDEB3177003C5602F7A53FBF8AA3543C38ECCE42B8`, a été extraite séparément dans `C:\LAB_ONLY\wdk-candidate-prop-19` et `C:\LAB_ONLY\wdk-standard-prop-19`. L'unique carte était sur le vSwitch de construction `Private` et Secure Boot actif.

| Variante | Debug x64 | Release x64 | INF standard |
|---|---|---|---|
| `/p:KvpLabDataCandidate=true` | 0, zéro avertissement et erreur ; SYS `KermariaVpnLabDataCandidate.sys`, SHA-256 `286856A92DCC0691E95CEABA73D6082EC6099A45BBC85FB93E4882E560D88B4E` | 0, zéro avertissement et erreur ; SYS du même nom, SHA-256 `4138D22DD77F95A66B172490B1CC68A386CE57A603EC946EED7BCD9367AAD034` | InfVerif `/w /v` : 0, `INF is VALID` sur la copie standard ; l'INF ne référence pas le SYS candidat. |
| Standard | 0, zéro avertissement et erreur ; SYS `KermariaVpnLabScaffold.sys`, SHA-256 `8670E88C8629A1A7F255B9F117376043F652257ADF0EE5EA09FFCDFD880E17B7` | 0, zéro avertissement et erreur ; SYS du même nom, SHA-256 `A486B68D4A7253B90871BCF06E51B0D3581AACCAA4FBF48EE6E07B911629CDCE` | InfVerif `/w /v` : 0, `INF is VALID`. |

Les journaux CL montrent `KVP_LAB_DATA_CANDIDATE=1` dans les deux configurations candidates et son absence des deux configurations standard. Les noms de SYS sont distincts. Les journaux, commandes et résumés sont conservés ici après transfert en mémoire et vérification SHA-256 ; les binlogs et les binaires restent dans la VM.

**Isolation des chemins du projet : échec.** Les SYS candidats ont été écrits dans `source\windows\driver\x64\Debug` et `x64\Release`, et non sous `LAB_ONLY_CANDIDATE\bin` comme prévu par le projet. La séparation de cet essai provient uniquement des deux extractions distinctes. Elle ne prouve pas que les variantes sont isolées lorsqu'elles sont construites dans une même extraction. Il faut corriger la priorité de `OutDir` et `IntDir`, puis vérifier réellement les chemins des SYS et objets après compilation des deux variantes sur la même source extraite avant toute affirmation d'isolation par le projet.

Aucun CAT ou CAB candidat n'a été généré ; aucun pilote n'a été signé, soumis, installé ou chargé. Ces compilations ne démontrent ni durée de vie sûre ni trafic Windows réel.
