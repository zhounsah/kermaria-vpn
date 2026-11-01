# Builds standard et candidat Pause — `e6f8ba3` — LAB_ONLY

Le 1er novembre 2026, les deux variantes du commit `e6f8ba3e62aa20ef2b61fd58dba08e3fa33a188b` ont été compilées successivement dans une même extraction neuve dans la VM de construction `KVP-WDK-BUILD-LAB`, UUID `e44d8b9f-0649-47e4-be63-065f9a761631`. L'archive transférée en mémoire a été vérifiée dans l'invité : SHA-256 `14897DABF83AD9826DBB8BB38F8421C28FC81C96D9F0B85B7E8E150B89E12CB0`. L'unique carte était sur le vSwitch de construction `Private` et Secure Boot actif.

Les quatre builds Debug/Release x64 ont rendu **0**, chacun avec **0 avertissement et 0 erreur**. InfVerif `/w /v` sur la copie de l'INF standard a rendu **0**, `INF is VALID`. Les logs, propriétés, codes et [résumé](summary.json) ont été transférés en mémoire et vérifiés par SHA-256 ; les binlogs et SYS restent dans la VM.

| Variante | SYS et SHA-256 |
|---|---|
| Standard Debug | `KermariaVpnLabScaffold.sys` : `A72518A71A3671C8C68DFA2C6B175CD8C784A34C88B564DC94ED0A941D19B8C1` |
| Standard Release | `KermariaVpnLabScaffold.sys` : `B80735C933A2BE83553C9B46E03D80ACF797F648FFF44DCF98F37290C32E4BB0` |
| Candidat Debug | `KermariaVpnLabDataCandidate.sys` : `37E87BC67CB37B3056EEDBF74C211DED5BD28190DAF6312E81FA083176CC1A8E` |
| Candidat Release | `KermariaVpnLabDataCandidate.sys` : `4A70DF4D0FA6CCC57AD19865677AAD7E210E43EC9041E63B60EBF564FB703723` |

Les logs CL montrent les définitions candidates uniquement pour la variante candidate. Les propriétés évaluées et les chemins `/Fo` et `/OUT` placent la variante standard sous `x64\Debug|Release`, le candidat sous `LAB_ONLY_CANDIDATE\obj|bin\x64\Debug|Release`. Pour chaque configuration, 24 objets standard et 25 candidats ont été observés ; `ndis_data_candidate_lab.obj` n'est présent que côté candidat. L'objet `ndis_pause_candidate_lab.obj` existe dans les deux variantes, ce qui ne prouve pas à lui seul quelles branches préprocesseur sont actives. Aucun nom `DataCandidate` n'a été trouvé dans les sorties standard, ni nom `Scaffold` dans les dossiers candidats examinés. Un override `OutDir` non isolé a été refusé avec code **1**.

Aucun CAT ni CAB candidat n'a été généré, et aucun pilote n'a été signé, soumis, installé ou chargé. La compilation de Pause ne démontre ni ordre correct des callbacks NDIS, ni durée de vie sûre, ni trafic Windows réel.
