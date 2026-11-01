# Phase 10B — non-régression intégrée, LAB_ONLY

Contrôles après intégration des sources `dff4732` (compilées au WDK) et des modules agent .NET de 10B. Les résultats ci-dessous portent sur des exécutables et doublures de test ; ils ne prouvent aucun chargement de pilote ni trafic Ethernet Windows.

| Contrôle | Résultat | Preuve et limite |
|---|---|---|
| Build WDK Debug/Release et InfVerif | 0/0/0, zéro avertissement et zéro erreur pour les builds | [Campagne distincte](../phase10b-wdk/README.md), dans la VM WDK. |
| C historique | 12 bancs réussis avec GCC, ASan et UBSan sous WSL | [Journal après la porte](c-models-after-gate.log). Le script suivi est CRLF sur le poste : une copie temporaire LF dans le même dossier a été exécutée puis supprimée. Le [premier échec](c-models.log) `set: Illegal option -` et une [tentative de conversion erronée](c-models-retry.log) ne sont pas comptés comme tests réussis. |
| C 10B | Sept bancs réussis : politique MAC, appels WDK simulés d'identité, dispatch fermé, contrôle SID, codec capacités, parseur IPC et porte de données | [Six premiers](c-10b.log) et [porte finale](c-data-gate-final.log). Le [premier appel du banc porte](c-data-gate.log) omettait `KVP_STUB_RX`, requis par la doublure, et a échoué à compiler ; il n'est pas compté. Doublures pour registre, RNG, NDIS et `SeAccessCheck` ; aucune preuve de concurrence noyau réelle. |
| .NET client/agent | Codes 0 ; build agent avec 0 avertissement/0 erreur | [Tests client finaux](dotnet-client-final.log) et [build agent](dotnet-agent-build.log) : pompe/codec sur endpoints fictifs, limites et erreurs ; aucun QUIC ni pilote réel. |
| API .NET | Code 0 | [Tests HTTP finaux](dotnet-api-final.log) avec rôles, organisation, idempotence et audit en laboratoire. |
| Web | 9 tests réussis ; build Vite réussi | [Tests finaux](web-test-final.log) et [build final](web-build-final.log). Aucun parcours Windows réel. |
| Scripts de préparation | Codes 0 | [Build EWDK](build-prep.log), [cohérence statique de 15 sources](package-static-final.log), [syntaxe du script SCM](service-parse.log). Aucun script SCM exécuté. |
| Rust | **77 tests réussis, 0 échec, 2 ignorés** sur 35 suites, code 0 après l'intégration finale | Le [premier essai hors ligne](rust.log) a échoué faute de cache `thiserror` dans la distribution WSL ; la [campagne finale réussie](rust-final.log) utilise le cache Cargo du poste (`CARGO_HOME`), sans changer le code ni accéder au réseau. |

Les binaires du pilote et le CAT non signé restent dans la VM de construction. Les journaux WDK et Inf2Cat sont archivés séparément. Aucune VM de recette n'a été créée ou démarrée, et aucun pilote n'a été installé ou chargé.
