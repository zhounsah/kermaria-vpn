# Guilhem — isolation d'une ouverture refusée du courtier, tranche 2

- Date : 2026-12-12 UTC. Base de campagne : `65610a538dbc7a283a2f7b36c0a36b0e427e74ec`. Première tranche : `f4121818`.
- Périmètre : tests locaux .NET SDK 10.0.405, fournisseurs transport et WFP simulés, DPAPI Windows réelle ; aucune modification d'un service, pilote, VPN, route ou banc.
- Défaut reproduit : dans `HostCoordinator.HandleAsync`, une demande `open` invalide réutilisant l'identifiant d'un bail déjà détenu déclenchait le nettoyage générique et fermait ce bail. Le test ajouté échouait avant correction.
- Correction : dans la section sérialisée, mémoriser le détenteur antérieur à `open` et l'exclure du nettoyage de cette ouverture ; un détenteur créé par la requête reste nettoyé après échec. Les erreurs de confirmation et de renouvellement gardent leur fermeture conservatrice.
- Vérification : `dotnet run --project windows/server/Kermaria.NativeGateway.Host/Tests/Host.Tests.csproj --artifacts-path .codex-build/guilhem-dotnet` : 143 assertions réussies. Les cas incluent ouverture invalide sur identifiant existant, fermeture étrangère, nettoyage d'un holder créé pendant une ouverture partielle, et limite globale inchangée. `git diff --check` : réussi.
- Limites : test du courtier avec fournisseurs simulés, pas de clients simultanés, pas de trafic ou d'état IPsec natif observé. La capacité reste égale à 1.
