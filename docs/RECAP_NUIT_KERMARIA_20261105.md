# Récapitulatif autonome — Kermaria VPN, 5 novembre 2026

## Dépôt et périmètre

- Worktree pilote : `C:\Users\zhounsah\AppData\Local\KermariaVPN\BuildRuns\p10-realdata-trial-01\source`, branche `lab/p10-realdata-trial-01`.
- HEAD initial vérifié propre : `f6c1721`. Dernier commit fonctionnel avant cette mise à jour : `3d0d02b`. Le HEAD final est le commit qui contient ce rapport (`git rev-parse HEAD` après intégration).
- Le worktree `wpf-refonte-20261105/source` a livré `d69f506`, intégré dans le pilote sous `b66ec63` après résolution du conflit documentaire. Les deux worktrees étaient propres au contrôle d'intégration.
- Aucun sous-agent n'a été lancé depuis cette conversation : l'outil de délégation exposé ici ne proposait pas Terra 6.1 High. Le chantier WPF distinct rapporte avoir utilisé trois sous-agents Terra High. La capture de l'utilisateur montre aussi Terra dans le sélecteur du chat ; son absence de la liste d'options de cet outil ne signifie pas une indisponibilité générale du modèle.

## Commits et fonctions livrées

| Commit | Fichiers | Résultat |
| --- | --- | --- |
| `995abb0` `test(l3): durcir le banc route-only sur doubles` | `windows/client/Kermaria.Client.Tests/PilotServiceTests.cs`, `Test-RouteOnly-LAB.ps1` | Vérification Ed25519 de la fixture avant les tests ; cas L3Required sans droit, préfixe exact, `/0` refusé, conflit d'interface, lecture/création IP Helper incertaine, déconnexion concurrente, suppression incertaine, journal et propriété ambigus après redémarrage. Les routes sont des objets en mémoire. |
| `385ac52` `feat(web): exposer ports et diagnostics observes` | `server/web/src/App.tsx`, `styles.css` | Vues Ports et Diagnostics en français/anglais. Elles utilisent l'instantané moteur et les capacités retournés par l'API authentifiée ; elles affichent des tirets ou l'indisponibilité si le moteur ne répond pas. Aucune statistique de trafic, route ou connectivité n'est inventée. |
| `cd746ba` `docs: consigner la reprise autonome du 5 novembre` | `docs/ETAT_IMPLEMENTATION.md`, `backlog/LOTS_CODEX.md`, ce fichier | Premier bilan de reprise. |
| `b66ec63` `feat(wpf): refondre le client Windows et ses vues de supervision` | Client WPF, tests, documentation et sept captures | Intégration du commit `d69f506` du worktree WPF dédié : sept pages, FR/EN, thèmes, préférences et états issus de l'IPC sécurisé. |
| `3d0d02b` `fix(wpf): traiter refus IPC et preferences invalides` | `MainViewModel.cs`, `ClientPreferences.cs`, `PilotViewModelTests.cs` | Un refus de `list` et un fichier de préférences trop volumineux deviennent des états indisponibles plutôt que des exceptions pouvant interrompre la fenêtre. |
| Commit de cette mise à jour | `docs/ETAT_IMPLEMENTATION.md`, `backlog/LOTS_CODEX.md`, ce fichier | Relevé intégré WPF et limites corrigées. |

## Vérifications exécutées

| Commande | Code de sortie et constat | Nature de la preuve |
| --- | --- | --- |
| `windows/client/Kermaria.Client.Tests/Test-RouteOnly-LAB.ps1` | `0` ; signature de fixture valide, altération refusée, `PilotServiceTests PASS` | Cryptographie de fixture et parcours .NET sur doubles. Le document de fixture n'est pas une politique appliquée par Rust et son certificat est fictif. |
| `dotnet run --project windows/client/Kermaria.Client.Tests/Kermaria.Client.Tests.csproj --configuration Release` | `0` ; suite complète terminée | Tests locaux, faux IPC/NDIS/QUIC et doubles réseau. Aucun SCM ni pilote exécuté dans cette suite. |
| `npm test` dans `server/web` | `0` ; 14 tests API réussis | Validation des contrats API avec réponses simulées. |
| `npm run build` dans `server/web` | `0` ; TypeScript et Vite compilés | Compilation de la console, sans essai visuel avec un moteur actif. |
| `dotnet build windows/client/Kermaria.Client/Kermaria.Client.csproj --configuration Release -warnaserror` | `0` ; zéro avertissement, zéro erreur après intégration WPF | Compilation du client Windows, sans session SCM active. |
| Suite client .NET Release après intégration WPF | `0` ; tests ViewModel, IPC et bancs de service locaux réussis | Doubles et tests locaux ; ne prouve aucune connexion du nouveau binaire en VM. |
| `git diff --check` | `0` avant les commits fonctionnels | Vérification de format du diff. |

Les scripts de recette `lab/sprint11-2-route-only/RouteSnapshot.csproj`, `Compare-RouteSnapshots.ps1` et le prévol route-only restent disponibles pour des relevés **en lecture seule**. Ils n'ont pas été exécutés sur QUAL ni C2 pendant cette reprise. Aucun artefact contenant des informations de réseau invité ou un secret n'a été ajouté.

## État réel et limites

- **Code livré :** cas supplémentaires du banc route-only, deux vues Web et refonte WPF intégrée avec correctif de refus IPC/préférences.
- **Testé avec doubles :** transitions `Connecting` → `Connected` uniquement après application simulée et `Disconnecting` → `Disconnected` après rollback simulé ; les effets incertains conservent journal et quarantaine. L'absence de droit L3 et les collisions refusent la connexion.
- **Testé visuellement :** le chantier WPF dédié a ouvert les sept pages en thème clair sur le poste Windows local, puis observé le thème sombre et l'anglais, service indisponible ; ses captures sont dans `windows/client/preuves/refonte-wpf-20261105/`. La vérification visuelle n'a pas été répétée après le correctif intégré. Aucun essai visuel Web avec moteur actif.
- **Testé nativement :** aucune route IPv4 ni règle NRPT créée, lue après création ou supprimée par ces commits. Aucun nouveau test SCM, NDIS ou QUIC sur VM.
- **NO-GO :** GO IPv4 natif Sprint 11.2 non acquis ; NRPT reste désactivé et 10E suspendue. QUAL conserve un ancien service MVP, sans manifeste machine ni identité VPN/politique valides prouvées ; la restauration du checkpoint `be5334bc-f1ad-46c0-b697-582fdb0f57cb` n'a pas été démontrée. L'ancienne opération CA refusée et le comparateur local refusé n'ont pas été retentés ou déplacés vers un autre canal.
- Aucune configuration HOME.BZH, SoftEther, VLAN, route, pare-feu, pilote ou VM n'a été modifiée pendant cette reprise.

## Suite priorisée

1. Qualifier le nouveau binaire WPF avec un service SCM et un profil autorisé dans une session Windows de laboratoire légitime ; comparer l'interface `Connected` à l'état authentifié du service. Cette qualification n'est pas couverte par les captures en état indisponible.
2. Compléter les contrats de supervision Web avec des données moteur supplémentaires seulement lorsque l'API les observe et les valide réellement ; conserver l'indisponibilité explicite.
3. Pour le GO natif route-only, réunir séparément une PKI VPN et une politique signée valides, la preuve de restauration du checkpoint, l'isolation et l'autorisation explicite avant tout essai sur QUAL. Capturer la table IPv4 avant, pendant et après, sur le bon IfIndex/GUID. Aucun essai 10E.
