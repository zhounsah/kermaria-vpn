# Phase 10B — non-régression intégrée, LAB_ONLY

Contrôles après intégration des sources `edea667` (compilées au WDK) et des modules agent .NET de 10B. Les résultats ci-dessous portent sur des exécutables et doublures de test ; ils ne prouvent aucun chargement de pilote ni trafic Ethernet Windows.

| Contrôle | Résultat | Preuve et limite |
|---|---|---|
| Build WDK Debug/Release et InfVerif | 0/0/0, zéro avertissement et zéro erreur pour les builds | [Campagne distincte](../phase10b-wdk/README.md), dans la VM WDK. |
| C historique | 12 bancs réussis avec GCC, ASan et UBSan sous WSL | [Journal final](c-models-final.log). Le script suivi est CRLF sur le poste : une copie temporaire LF dans le même dossier a été exécutée puis supprimée. Le [premier échec](c-models.log) `set: Illegal option -` et une [tentative de conversion erronée](c-models-retry.log) ne sont pas comptés comme tests réussis. |
| C 10B | Six bancs réussis : politique MAC, appels WDK simulés d'identité, dispatch fermé, contrôle SID, codec capacités, parseur IPC | [Journal](c-10b.log). Doublures, y compris pour le registre, le RNG et `SeAccessCheck` ; ni ABI, ni jeton, ni concurrence noyau réels. |
| .NET client/agent | Codes 0 ; build agent avec 0 avertissement/0 erreur | [Journal client](dotnet-client.log) et [build agent](dotnet-agent-build.log) : tests de pompe/codec sur endpoints fictifs, limites et erreurs ; aucun QUIC ni pilote réel. |
| API .NET | Code 0 | [Tests HTTP](dotnet-api.log) avec rôles, organisation, idempotence et audit en laboratoire. |
| Web | 9 tests réussis ; build Vite réussi | [Tests](web-test.log) et [build](web-build.log). Aucun parcours Windows réel. |
| Scripts de préparation | Codes 0 | [Build EWDK](build-prep.log), [cohérence statique de 14 sources](package-static.log), [syntaxe du script SCM](service-parse.log). Aucun script SCM exécuté. |
| Rust | **77 tests réussis, 0 échec, 2 ignorés** sur 35 suites, code 0 | Le [premier essai hors ligne](rust.log) a échoué faute de cache `thiserror` dans la distribution WSL ; [la reprise réussie](rust-retry.log) utilise le cache Cargo du poste (`CARGO_HOME`), sans changer le code ni accéder au réseau. |

Les binaires du pilote et le CAT non signé restent dans la VM de construction. Les journaux WDK et Inf2Cat sont archivés séparément. Aucune VM de recette n'a été créée ou démarrée, et aucun pilote n'a été installé ou chargé.
