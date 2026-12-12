# Compatibilité des fixtures d’admission et de restitution DNS

12 décembre 2026. La première exécution de `Kermaria.Client.Tests --sprint11-2-network` a échoué à la compilation. L’ajout du grant Password avait fait dépendre le fichier d’admission commun de `Kermaria.NetworkAccess`. Plusieurs anciens harnais compilent ce fichier directement sans référencer les droits réseau.

La propriété et son attachement ont été transférés dans la partie KVP4 du type d’admission. Le client commercial garde la même propriété interne et le même chemin de vérification. Les harnais qui lient seulement la source d’admission retrouvent leur compilation. Les profils et le protocole QUIC restent inchangés.

Le rejeu `dotnet run --project windows/client/Kermaria.Client.Tests/Kermaria.Client.Tests.csproj -c Release -- --sprint11-2-network` donne un succès. Les tests exercent CIM NRPT, routes, propriété des règles, journal et restitution sur doubles. `dotnet run --project windows/client/Kermaria.Agent.Tests/L3QualificationTests.csproj -c Release` réussit avec le grant, le DNS signé, l’expiration au repos et les refus KVP4. Aucun changement de route, de règle NRPT ou de service Windows n’a été réalisé dans ce test. Les harnais WSS/CONNECT de l’orchestrateur restent hors du diff.
