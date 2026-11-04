# Preuves locales — diagnostic révocation

Base source `71295a1ba42aee2538aa30b1704cea279cd7f400`. `tests.log` : `dotnet run --project windows/client/Kermaria.Client.Tests/Kermaria.Client.Tests.csproj -c Release -- --phase10e-revoke-diagnostic`, code 0, tests sur doubles. `build.log` : `dotnet build windows/client/Kermaria.Agent/Kermaria.Agent.csproj -c Release --no-restore`, code 0 après restauration préalable, zéro avertissement/erreur. La première commande build sans restauration a échoué code 1 (`NETSDK1004`), puis `dotnet build ... -c Release` a restauré et réussi code 0. Aucun test natif ni modification de VM. Voir le rapport dans docs.

Approfondissement : `retry-tests.log` code 0 couvre réponse occupée puis succès, identité de requête, épuisement et refus d’accès ; `retry-build.log` code 0, zéro avertissement et erreur. `ntstatus-map.txt` consigne la conversion locale `RtlNtStatusToDosError`. Les tests sont sur doubles, sans campagne native.
