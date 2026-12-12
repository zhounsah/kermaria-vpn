# 12 décembre 2026 · Profil commercial TLS/TCP via HTTP CONNECT

RDC-07, Windows, .NET SDK 10.0.403. Base c26f64a2. Les preuves du 11 décembre concernaient WSS et CONNECT sur des sockets de boucle locale. Elles laissaient le client commercial bloqué à l’import du profil pour un proxy.

Le même import administrateur accepte maintenant un proxy IPv4 fixe fourni dans le JSON du profil ou saisi dans l’assistant. Il affiche l’adresse du proxy et chaque cible TLS avant confirmation. Il refuse un conflit entre les sources de configuration, une adresse incompatible avec le profil et une interface de revue qui ne sait pas montrer le proxy. L’empreinte revue et le profil publié couvrent le proxy. Le moteur client conserve le chemin TLS/TCP existant, l’identité du serveur, la validation de chaîne, les empreintes des cibles, la révocation et les admissions KVP4/KVP5. L’implémentation CONNECT utilise un proxy sans authentification et un tunnel sans interception TLS.

| Commande | Preuve |
| --- | --- |
| `dotnet run --project windows/client/Kermaria.Agent.Tests/Kermaria.Agent.Tests.csproj -c Release -- --commercial-profile-import` | Le témoin échoue sur la base avec « Profil commercial TLS direct invalide ». Après le correctif, 120 vérifications passent, dont import, conflit, adresse rejetée, approbation par le même opérateur et refus de réutilisation. Stockage en mémoire pour la publication, lecture locale native et refus de destination détenue par l’utilisateur. Publication protégée ignorée, jeton sans élévation. |
| `dotnet run --no-build --project windows/client/Kermaria.Agent.Tests/Kermaria.Agent.Tests.csproj -c Release -- --protocol-selection` | Sélection des protocoles et des chemins, refus cumulés de repli sur échec de sécurité, socket TCP locale. |
| `dotnet build windows/client/Kermaria.L3Active.Client.UiTests/Kermaria.L3Active.Client.UiTests.csproj -c Release -warnaserror` puis `dotnet run --no-build --project windows/client/Kermaria.L3Active.Client.UiTests/Kermaria.L3Active.Client.UiTests.csproj -c Release -- --import-proxy-contract` | Build sans avertissement. Cinq contrôles WPF via un service injecté et sans fenêtre affichée. Affichage du proxy et de la cible, refus des entrées invalides et d’une réponse discordante. |

## Essai à exécuter sur un candidat signé

Exporter le profil de recette d’un hub avec les droits explicitement prévus. Importer via l’assistant en renseignant le proxy de recette qui autorise la cible VPN attendue. Observer le tuple TCP du client vers le proxy, la destination CONNECT et la révision moteur. Confirmer l’admission, le trafic des deux côtés et la restitution après OFF. Refaire en L2/TAP et L3/Wintun, puis avec un refus CONNECT ou 407. Vérifier l’absence de tentative TCP directe vers le serveur. Le contrôle de CRL conserve son propre chemin réseau.

Les seuls essais propres à ce lot portent sur sources et composants locaux. Le scénario de tunnel commercial installé via CONNECT reste à exécuter. WSS suit un parcours de transport et d’admission distinct.
