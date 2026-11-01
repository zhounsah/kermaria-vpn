# Builds standard et RX candidat — `c101ec2` — LAB_ONLY

Le 1er novembre 2026, les variantes du commit `c101ec28a6bb7aeac97a4fcdd54b432cfeeba621` ont été compilées successivement dans une extraction neuve de la VM de construction `KVP-WDK-BUILD-LAB`, UUID `e44d8b9f-0649-47e4-be63-065f9a761631`. L'archive Git vérifiée dans l'invité porte le SHA-256 `C5974F4449929A3203E793781B86015112D7277DDD895F5044C6C31BBF215621`. La VM utilisait son vSwitch de construction `Private` et Secure Boot actif.

Les quatre builds Debug/Release x64 ont rendu **0**, chacun avec **0 avertissement et 0 erreur**. InfVerif `/w /v` sur l'INF standard a rendu **0**, `INF is VALID`. Les logs, propriétés, codes et [résumé](summary.json) sont archivés ici après transfert en mémoire et vérification SHA-256 ; binlogs et SYS restent dans la VM.

| Variante | SYS et SHA-256 |
|---|---|
| Standard Debug | `KermariaVpnLabScaffold.sys` : `7BCAADF4897341DE57A1DE76A0793047202B11AF8A0A559CEFD17D10018DF4BC` |
| Standard Release | `KermariaVpnLabScaffold.sys` : `6832D71D74D2C6B6FB0C71F04A7EBE254D88973CB50AC3C47F6EE5321975B897` |
| Candidat Debug | `KermariaVpnLabDataCandidate.sys` : `D11C86D870AACAFD564DDE8084E9C817280AD7601FD209C074FE92ADFB7CDE23` |
| Candidat Release | `KermariaVpnLabDataCandidate.sys` : `0BFC15273791EDC768B35AF5457867D81BF913356D471A38CC4A1AB64004A968` |

Les logs montrent les définitions candidates uniquement pour la variante candidate et des chemins d'objets et SYS distincts. Les répertoires standard contiennent 24 objets et les candidats 25 ; `ndis_data_candidate_lab.obj` n'existe que côté candidat. `dumpbin /symbols` sur `ndis_skeleton.obj` Debug et Release trouve `KvpAdapterCandidateRxAcquire` et `KvpAdapterCandidateRxFinish` définis côté candidat et absents côté standard. Ces symboles ne prouvent ni activation du résolveur RX ni exécution. Un override `OutDir` non isolé a été refusé avec code **1**.

L'[analyse Code Analysis du candidat](../../phase10c-code-analysis-c101ec2/README.md) est une compilation séparée. Aucun CAT ou CAB candidat n'a été généré ; aucun pilote n'a été signé, soumis, installé ou chargé. Ces preuves ne démontrent ni réentrance sûre en noyau ni trafic Windows réel.
