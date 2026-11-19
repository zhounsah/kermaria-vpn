# Preuves de l’import commercial du 19 novembre 2026

Base : `362f8839`. Toutes les identités et configurations créées par les tests sont des fixtures indépendantes. Aucune connexion VPN n’a été établie dans ce lot.

| Fichier | Preuve |
|---|---|
| `import-tests.log` | 59 contrôles ; contrats en mémoire, source native, destination utilisateur refusée, continuité CRL |
| `wpf-tests.log` | 15 contrôles WPF d’import et 20 contrôles WPF de connexion ; service injecté |
| `native-protected-import-final.json` | Résultat du connecteur admin RDC-07 : 19 contrôles du stockage protégé réel sur dossier LAB isolé, puis retrait vérifié |
| `native-protected-import.json` | Premier passage natif de 13 contrôles, avant ajout du scénario stockage vierge |
| `snapshot-tests.log`, `client-tests.log`, `managed-tests.log`, `trust-tests.log` | Régressions ciblées |
| `service-build.log`, `agent-build.log`, `client-build.log` | Compilations Release |
| `import-review-lab-only.png`, `import-accessibility.txt` | Revue de confiance rendue sous Windows, données fictives et consentement non donné |

```powershell
dotnet run --project windows/client/Kermaria.Agent.Tests/Kermaria.Agent.Tests.csproj -c Release -- --commercial-profile-import
dotnet run --project windows/client/Kermaria.L3Active.Client.UiTests/Kermaria.L3Active.Client.UiTests.csproj -c Release
dotnet run --project windows/client/Kermaria.Agent.Tests/Kermaria.Agent.Tests.csproj -c Release -- --connection-snapshot
dotnet run --project windows/client/Kermaria.Agent.Tests/Kermaria.Agent.Tests.csproj -c Release -- --managed-local
dotnet run --project windows/client/Kermaria.Agent.Tests/Kermaria.Agent.Tests.csproj -c Release -- --profile-trust-root
dotnet run --project windows/client/Kermaria.L3Active.Client.Tests/Kermaria.L3Active.Client.Tests.csproj -c Release
dotnet build windows/client/Kermaria.ServiceHost/Kermaria.ServiceHost.csproj -c Release
# Uniquement en administrateur : crée et retire son nouveau dossier LAB privé,
# sans changer le stockage réel du client ni les services.
windows/client/Kermaria.Agent.Tests/bin/Release/net10.0-windows/Kermaria.Agent.Tests.exe --commercial-profile-import-native
git diff --check
```

Le passage élevé a utilisé le connecteur local RDC-07 avec vérification préalable du nom de machine et du jeton administrateur. Les deux sorties JSON gardent les codes de retour, limites de temps et messages du connecteur. Elles ne prouvent pas le parcours UAC/IPC des services installés ni un tunnel réseau.
