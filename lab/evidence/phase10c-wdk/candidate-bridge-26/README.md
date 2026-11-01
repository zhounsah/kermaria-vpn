# Builds standard et pont candidat — `a0462a2` — LAB_ONLY

Le 1er novembre 2026, les variantes du commit `a0462a2aee8d93d2ef69465173cfed054c200987` ont été compilées successivement dans une extraction neuve de la VM de construction `KVP-WDK-BUILD-LAB`, UUID `e44d8b9f-0649-47e4-be63-065f9a761631`. L'archive Git vérifiée dans l'invité porte le SHA-256 `91192397C3CF9215CBA0BF63E33818D417196BC9F397EB776444AD5D60A9487B`. La VM utilisait son vSwitch de construction `Private` et Secure Boot actif.

Les quatre builds Debug/Release x64 ont rendu **0**, chacun avec **0 avertissement et 0 erreur**. InfVerif `/w /v` sur l'INF standard a rendu **0**, `INF is VALID`. Les logs, propriétés, codes et [résumé](summary.json) sont archivés ici après transfert en mémoire et vérification SHA-256 ; binlogs et SYS restent dans la VM.

| Variante | SYS et SHA-256 |
|---|---|
| Standard Debug | `KermariaVpnLabScaffold.sys` : `9E120B3A071B791161BA94ECDD46AD460CE70502D44C01FFBC6FBE0E260F6C33` |
| Standard Release | `KermariaVpnLabScaffold.sys` : `03EE94AE7EB6983EE1662F5A56DC673B27A59F4DF3075D848015869FCA95BAAB` |
| Candidat Debug | `KermariaVpnLabDataCandidate.sys` : `7FED7676BC59E803849DD3FBD149942FB5ED6C22B932966996DE073B5778A747` |
| Candidat Release | `KermariaVpnLabDataCandidate.sys` : `FBCAE98EFA2AE051202E948E5D136C07EF033D3E7ADD7E4DDC19DCF82CDE8253` |

Les définitions candidates apparaissent uniquement dans les logs candidats, et les chemins d'objets et SYS sont distincts. Chaque configuration compte 24 objets standard et 25 candidats ; `ndis_data_candidate_lab.obj` n'existe que côté candidat, aucun nom `DataCandidate` n'a été trouvé dans les sorties standard, ni nom `Scaffold` dans les dossiers candidats examinés. Un override `OutDir` non isolé a été refusé avec code **1**.

L'[analyse statique du candidat](../../phase10c-code-analysis-a0462a2/README.md) est un build distinct. Aucun CAT ou CAB candidat n'a été généré ; aucun pilote n'a été signé, soumis, installé ou chargé. Ces résultats ne démontrent ni réentrance sûre en noyau ni trafic Windows réel.
