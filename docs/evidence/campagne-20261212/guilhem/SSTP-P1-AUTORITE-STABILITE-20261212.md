# SSTP P1 — stabilité de l'autorité pendant un cycle

12 décembre 2026, poste Windows x64, SDK .NET 10.0.405. Base source :
`65610a538dbc7a283a2f7b36c0a36b0e427e74ec`. Tests isolés, sans dial,
hangup natif, tunnel, service ni modification de route.

## Résultat

Le cycle interne conserve les objets immuables de demande et de routes ainsi
que les identifiants de session et de politique et le type EAP initialement
validés. Il vérifie leur stabilité avant le démarrage, après la baseline et
pendant la vérification et la supervision. Il compare les observations à cet
instantané et refuse une dérive détectée. Un handle exclusivement possédé sur
double est raccroché ; si l'autorité a changé, la restitution des routes ne
peut être attribuée à la baseline initiale et le cycle reste en quarantaine.
Une modification durant la confirmation de restitution garde aussi la
quarantaine. Les objets et identifiants ne sont pas publiés dans les résultats.

La régression ajoutée a échoué avant correction dès la substitution pendant la
baseline (6 tests passés, code 1). Après correction, les substitutions de
session, politique, EAP, demande et routes sont exercées avant démarrage,
pendant l'observation et après candidat ; une substitution pendant la
restitution est aussi exercée.

## Vérification

Depuis la racine du worktree :

- `dotnet run --project windows/client/Kermaria.Sstp.Tests/Kermaria.Sstp.Tests.csproj -- --dial-fixtures` : 45 tests, code 0.
- `dotnet run --no-build --project windows/client/Kermaria.Sstp.Tests/Kermaria.Sstp.Tests.csproj -- --fixtures` : 17 tests, code 0.
- Même commande avec `--route-fixtures` : 18 tests, code 0.
- `dotnet run --project windows/client/Kermaria.Sstp/Tests/Kermaria.Sstp.SupervisionTests.csproj` : 30 scénarios, code 0.

## Limites et arbitrage à transmettre

Cette stabilisation ne prouve ni signature, ni identité authentifiée, ni
absence de course ABA, ni exclusivité native. Les getters et fournisseurs
restent une frontière de confiance ; les vérifications ne sont pas atomiques.
La capacité native reste non émettable et l'entrée publique reste désactivée.
Il n'existe dans ce lot aucun producteur d'autorité, aucune acquisition EAP,
aucune preuve native corrélant principal, transport SSTP, handle, interface et
routes, ni fournisseur serveur. Aucun `Connected` ou trafic réel n'est prouvé.

Pour activer, le responsable doit arrêter un modèle d'autorité indépendant
liant une politique L3 signée et révocable, un principal authentifié et
l'identité/configuration EAP effectivement consommées par RAS, la stabilité
PBK et l'exclusivité ou une sémantique de référence et de teardown sûre. Il
faut ensuite raccorder les preuves natives transport/interface/routes/IPv6/DNS
à la même session, puis qualifier sur le banc autorisé. Une projection PPP EAP
ou un nom fourni par l'appelant ne suffit pas à démontrer l'identité ni SSTP.
