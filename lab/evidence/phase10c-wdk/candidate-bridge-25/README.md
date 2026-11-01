# Builds standard et pont candidat — `a67758d` — LAB_ONLY

Le 1er novembre 2026, les variantes du commit `a67758d5d04f2d49d6fe04321cb20fa44b67642c` ont été compilées successivement dans une extraction neuve de la VM de construction `KVP-WDK-BUILD-LAB`, UUID `e44d8b9f-0649-47e4-be63-065f9a761631`. L'archive Git vérifiée dans l'invité porte le SHA-256 `2050ECF95C8606DC4246018254DFA416206B88C4982D27587CBF735EF551FA0A`. La VM utilisait son vSwitch de construction `Private` et Secure Boot actif.

Les quatre builds Debug/Release x64 ont rendu **0**, chacun avec **0 avertissement et 0 erreur**. InfVerif `/w /v` sur l'INF standard a rendu **0**, `INF is VALID`. Les logs, propriétés, codes et [résumé](summary.json) sont archivés ici après transfert en mémoire et vérification SHA-256 ; binlogs et SYS restent dans la VM.

| Variante | SYS et SHA-256 |
|---|---|
| Standard Debug | `KermariaVpnLabScaffold.sys` : `CAC559FA104E0A3E08AB49779B04B13A283E997FC587E1FC21AD931B10C8865D` |
| Standard Release | `KermariaVpnLabScaffold.sys` : `9718F330A8A72A92C4C61F76C7E32B369A48F03CBCA67EED45B780C7A3A32BB0` |
| Candidat Debug | `KermariaVpnLabDataCandidate.sys` : `7097F3E48C4238C669EBE03128B56B637700DFDF88DF974D363A3E55A6DF5A9B` |
| Candidat Release | `KermariaVpnLabDataCandidate.sys` : `55530E740DD06FFEA6557E4F67E31A28C927588B4564AF726E4638B497EA4A5A` |

Les logs montrent les définitions candidates uniquement pour la variante candidate et des chemins d'objets et SYS distincts. Un override `OutDir` non isolé a été refusé avec code **1**. Après ce build, une course de publication du candidat a été signalée et nécessite correction ; cette preuve reste historique et ne qualifie pas ce code. Le résolveur réel reste fermé selon l'état de la source.

Aucun CAT ou CAB candidat n'a été généré ; aucun pilote n'a été signé, soumis, installé ou chargé. Ces résultats ne démontrent ni réentrance sûre en noyau ni trafic Windows réel.
