# Preuves du lot connexion client du 19 novembre 2026

Base de développement : `ad74b637`, `main`. Fixtures explicitement séparées des exécutables commerciaux et du stockage de configuration réel.

| Fichier | Portée |
|---|---|
| `client-tests.log` | 58 contrôles supplémentaires et suites existantes de contrats client ; pas de VPN |
| `snapshot-tests.log` | 39 contrôles de liaison de demande, retransmission et refus de profil modifié ; pas d'IPC réel |
| `wpf-tests.log` | 20 contrôles natifs de l'interface WPF avec données fictives, dialogue annulé et aucun appel VPN |
| `managed-tests.log` | Contrats de profils administrés et MTU avec doubles |
| `trust-tests.log` | Racine publique embarquée et intégrité du profil, sans magasin système modifié |
| `agent-root-tests.log` | Racines, SCM et état initial ; la lecture d'une racine réellement absente est explicitement ignorée |
| `service-build.log` | Compilation Release du ServiceHost et de l'agent |
| `connection-lab-only.png` | Capture Windows de l'interface réelle, fixture LAB_ONLY et état déconnecté |
| `connection-accessibility.txt` | Arbre d'accessibilité correspondant à cette capture |

Commandes depuis la racine du dépôt :

```powershell
dotnet run --project windows/client/Kermaria.L3Active.Client.Tests/Kermaria.L3Active.Client.Tests.csproj -c Release
dotnet run --project windows/client/Kermaria.L3Active.Client.UiTests/Kermaria.L3Active.Client.UiTests.csproj -c Release
dotnet run --project windows/client/Kermaria.Agent.Tests/Kermaria.Agent.Tests.csproj -c Release -- --connection-snapshot
dotnet run --project windows/client/Kermaria.Agent.Tests/Kermaria.Agent.Tests.csproj -c Release -- --managed-local
dotnet run --project windows/client/Kermaria.Agent.Tests/Kermaria.Agent.Tests.csproj -c Release -- --profile-trust-root
dotnet run --project windows/client/Kermaria.Agent.Tests/Kermaria.Agent.Tests.csproj -c Release -- --canonical-root
dotnet build windows/client/Kermaria.ServiceHost/Kermaria.ServiceHost.csproj -c Release
git diff --check
```

L'application `UiTests` ne fait pas partie du produit. Son mode `--preview` montre les données fictives après les contrôles ; les commandes VPN y sont bloquées. La capture n'est pas une preuve réseau. Aucun profil installé, aucune identité réelle, aucun tunnel lancé, aucun pont créé dans cette campagne.
