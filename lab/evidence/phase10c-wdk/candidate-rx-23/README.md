# Builds standard et RX candidat — `4be7488` — LAB_ONLY

Le 1er novembre 2026, les deux variantes du commit `4be7488fe50bac5603128d5165330b241c28d178` ont été compilées successivement dans une même extraction neuve dans la VM de construction `KVP-WDK-BUILD-LAB`, UUID `e44d8b9f-0649-47e4-be63-065f9a761631`. L'archive Git vérifiée dans l'invité porte le SHA-256 `2CB0EE07CF85466C12414690594A1C84AFAB96416298161A683DE3F60FA200AE`. L'unique carte était sur le vSwitch de construction `Private` et Secure Boot actif.

Les quatre builds Debug/Release x64 ont rendu **0**, chacun avec **0 avertissement et 0 erreur**. InfVerif `/w /v` sur l'INF standard a rendu **0**, `INF is VALID`. Les logs, propriétés, codes et [résumé](summary.json) sont archivés ici après transfert en mémoire et vérification SHA-256 ; binlogs et SYS restent dans la VM.

| Variante | SYS et SHA-256 |
|---|---|
| Standard Debug | `KermariaVpnLabScaffold.sys` : `A9A95560ADF89E89D11008544C21399F545670844CB16B231ADBAF5DEA4583E6` |
| Standard Release | `KermariaVpnLabScaffold.sys` : `6A633CABD99AF2CEC23494728DF7956D6D1FE263A9BC833A7CA714D0F388991E` |
| Candidat Debug | `KermariaVpnLabDataCandidate.sys` : `6E417A26CBD791CD1BCE911A4203F3AEAB13949CDCFE3BCB07C35E93DF50050A` |
| Candidat Release | `KermariaVpnLabDataCandidate.sys` : `62E4DA23B8BF5598C98AB7D18A39ED0D711BFE4A0D28CD9F1E10AEC2B8B2C9D0` |

Les logs montrent les définitions candidates uniquement pour la variante candidate et des chemins d'objets et SYS distincts. Les répertoires standard contiennent 24 objets et les candidats 25 ; `ndis_data_candidate_lab.obj` n'existe que côté candidat. L'inspection `dumpbin /symbols` des objets `ndis_skeleton.obj` Debug et Release a trouvé `KvpAdapterCandidateRxAcquire` et `KvpAdapterCandidateRxFinish` définis côté candidat et absents côté standard. Ces symboles d'objet ne prouvent pas l'activation du résolveur RX ni l'exécution du code. Un override `OutDir` non isolé a été refusé avec code **1**.

Aucun CAT ou CAB candidat n'a été généré ; aucun pilote n'a été signé, soumis, installé ou chargé. Ces preuves ne démontrent ni réentrance sûre en noyau ni trafic Windows réel.
