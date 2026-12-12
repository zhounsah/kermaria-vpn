# Guilhem — deux coordinateurs L2TP/PPP sur fixture

- Date : 2026-12-12 UTC. Base de campagne : `65610a538dbc7a283a2f7b36c0a36b0e427e74ec`. Poste Windows, .NET SDK 10.0.405, cryptographie Windows CNG ; aucun changement de service, pilote, VPN ou réseau.
- `dotnet run --project windows/server/Kermaria.NativeGateway.Transport/Tests/Transport.Tests.csproj --artifacts-path .codex-build/guilhem-dotnet` : 387 contrôles synthétiques réussis.
- La fixture ouvre deux coordinateurs distincts : identifiants de bail, identités PPP, adresses et jetons d'association différents ; numéros L2TP locaux volontairement identiques. Chaque coordinateur termine LCP, MS-CHAPv2 et IPCP. Les jetons croisés sont refusés ; après fermeture du premier coordinateur, le second accepte encore des données et produit des trames.
- Les jetons d'association sont injectés par le test. Il ne démontre pas leur attribution aux datagrammes par Windows, ni des sessions IPsec ou PPP réelles, ni l'isolation des adaptateurs, des filtres, des adresses ou du courtier. Le plafond réel reste inchangé à 1.
