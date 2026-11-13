# Sprint 11.2 — vérification intégrée du 4 novembre 2026

Branche `lab/p10-realdata-trial-01`, base `6d4c598`. Relevés de cette reprise vers 21:40 UTC. Tous les essais ci-dessous sont locaux ou en lecture seule ; aucune mutation réseau Windows ni déploiement HOME.BZH. La phase 10E n'a pas été lancée.

| Contrôle | Résultat observé | Portée |
| --- | --- | --- |
| `dotnet build windows/client/Kermaria.Agent/Kermaria.Agent.csproj -c Release -warnaserror` | code 0, 0 avertissement, 0 erreur | Compilation du service, pas exécution sous SCM |
| `dotnet run -c Release --project windows/client/Kermaria.Client.Tests/Kermaria.Client.Tests.csproj` | code 0 ; cas `NetworkChangeSet` et rollback NRPT réussis | Doubles et certificats synthétiques, pas de route ni DNS OS |
| `dotnet run -c Release --project server/control-api/Kermaria.ControlApi.IntegrationTests/Kermaria.ControlApi.IntegrationTests.csproj` | code 0 | Serveur HTTP local et faux moteur pour les cas L3, pas de listener mTLS en VM |
| `npm test -- --run` dans `server/web` | 14/14 réussis | Tests de console locale |
| `npm run build` dans `server/web` | code 0 | TypeScript et Vite |
| Tests Rust du lot Rust, avant le correctif NRPT Windows | 25 réussis ; build Release serveur réussi | Moteur local, pas de trafic L3 Windows |

Une relance Rust depuis le shell courant avec `cargo +1.88.0 test -p kvp-policy -p kvp-server --offline --locked` a échoué avant les tests : `dlltool.exe` introuvable par le toolchain Windows GNU. Le même essai hors ligne sous WSL a échoué lors de la résolution de `thiserror`, absent du cache Linux. Aucun changement Rust n'a suivi la réussite du lot Rust ; ces deux échecs d'environnement ne sont pas comptés comme une réussite de relance.

Sur C2, le [relevé NRPT privé en lecture seule](nrpt-c2-readonly-20261104.json) voit la classe et ses méthodes, zéro règle et un miniport Kermaria. Sur l'hôte de développement, `Invoke-CimMethod` et `CimSession.InvokeMethod` sur `PS_DnsClientNrptPolicy.Get(Effective=true)` n'ont fourni ni valeur de retour ni tableau de sortie quand aucune règle effective n'était présente. Il serait dangereux d'interpréter cette sortie nulle comme une table vide sur toutes les versions. Le backend natif reste donc désactivé et refuse toute autorisation contenant du DNS.

Le [diagnostic privé 11.1](../sprint11-1/gap11-2-diagnostic-20261104.md) a observé le relais absent et les anciennes références PKI/politique expirées. L'opération CA précédemment refusée n'a pas été répétée. Aucun parcours Web → WPF → session L3, résolution split DNS, deux sous-réseaux ou rollback OS n'est prouvé. **NO-GO produit 11.2.**
