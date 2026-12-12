# Mesures des transports .NET en boucle locale — 12 décembre 2026

**État : BLOQUÉ avant transfert ; aucune mesure de débit ou de latence exploitable.** Le harnais ajouté compile mais son serveur TLS de fixture ne démarre pas avec sa clé éphémère sous Schannel. Son code est un travail partiel reproductible, pas un test réussi ni une correction du produit.

## Périmètre et environnement

- Worktree `C:/Users/zhounsah/.codex/worktrees/vpn1212-robert-client-transports/kermaria-vpn`, branche `codex/vpn1212-robert-client-transports`, base `48e3ec2079accf0c4780caf01de882d4344a5eef` ; état initial propre.
- Windows 10.0.26300, SDK .NET 10.0.405, runtime .NET 10.0.16, exécution locale du 12 décembre vers 20 h 42 UTC. Node v24.19.0 est disponible ; il n'a pas été utilisé dans cet essai.
- Sources de test : `windows/client/Kermaria.Agent.Tests/TransportLoopbackBenchmark.cs` et option dédiée dans `Program.cs`. Aucune modification du client de production, du moteur, de la matrice, de main ou d'un banc.
- Les sockets du harnais sont limités à `127.0.0.1`. Certificats et clés de cette tentative ont été créés en mémoire. Aucun transport admis, tunnel VPN ou pilote n'est impliqué.

## Méthode prévue et limites

Le harnais prévoit TLS direct, WSS direct, TLS via CONNECT et WSS via CONNECT ; une ouverture distincte est prévue pour chaque cas. Pour chaque sens, il prévoit 8 192 trames de 1 400 octets, soit 11 468 800 octets de charge utile reçue, en lots de 32, vérifiés en réception. Le débit prévu divise ce volume par le temps entre le départ et la fin de réception effective ; une fenêtre totale de trois secondes inclut ensuite l'attente inactive éventuelle. Un échauffement et quatre répétitions par cas sont prévus avec ordre tournant. Cette méthode vise le même volume et la même fenêtre totale, mais les durées de transfert actif diffèrent nécessairement. Les trames contiennent une charge identique : leur comparaison détecte une altération, sans prouver l'ordre de trames distinctes.

Le TLS direct du harnais utilise `SslStream`, la politique de chaîne et l'épinglage du client ainsi que `HttpConnectTunnel` pour CONNECT ; WSS utilise `WssDataTransport.OpenSocketAsync` et les deux chemins utilisent le cadrage `QuicFrameCodecLab`. L'ouverture WSS est une primitive **avant** vérification de révocation fraîche et admission : elle n'est pas `WssDataTransport.ConnectViaAsync`. Le TLS direct n'est pas `TlsTransportActive.ConnectAsync`. Les contrôles `QuicTransportActive.ValidateEndpoint` et `ActiveHttpProxy.Parse` refusent respectivement les adresses de boucle locale pour le transport actif et le profil proxy. Ils ne sont ni modifiés ni déclarés franchis. Les résultats attendus auraient donc décrit le coût de primitives locales, pas celui d'une session VPN complète, d'un moteur serveur ou d'un réseau réel.

## Construction et résultat observé

Une seule construction ciblée, avec dépendances du projet et cache NuGet isolés dans le dossier de tests, a été lancée depuis le worktree ; aucune construction Cargo :

```powershell
$root = 'C:\Users\zhounsah\.codex\worktrees\vpn1212-robert-client-transports\kermaria-vpn'
$scratch = Join-Path $root 'windows\client\Kermaria.Agent.Tests\artifacts\transport-loopback'
$env:TEMP = Join-Path $scratch 'temp'; $env:TMP = $env:TEMP
$env:DOTNET_CLI_HOME = Join-Path $scratch 'cli'
$env:DOTNET_SKIP_FIRST_TIME_EXPERIENCE = '1'; $env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
$env:NUGET_PACKAGES = Join-Path $scratch 'nuget'
$env:NUGET_HTTP_CACHE_PATH = Join-Path $scratch 'http-cache'
dotnet build (Join-Path $root 'windows\client\Kermaria.Agent.Tests\Kermaria.Agent.Tests.csproj') --artifacts-path (Join-Path $scratch 'build') --source C:\Users\zhounsah\.nuget\packages --nologo -v minimal
dotnet (Join-Path $scratch 'build\bin\Kermaria.Agent.Tests\debug\Kermaria.Agent.Tests.dll') --transport-loopback-benchmark
```

Construction : **réussie, 0 avertissement, 0 erreur**, configuration Debug. Au premier lancement CLI isolé, .NET a affiché son message standard « Installation d'un certificat de développement HTTPS ASP.NET Core » ; aucune commande de confiance n'a été exécutée et la création effective n'a pas été vérifiée. Le message est conservé comme limite de traçabilité, sans affirmation sur l'état du magasin.

Exécution : la configuration a été affichée, puis la première ouverture TLS d'échauffement a échoué dans `SslStream.AuthenticateAsServerAsync` : `AuthenticationException: Authentication failed because the platform does not support ephemeral keys`, cause Schannel `0x8009030E` (« Aucune information d’identification n’est disponible dans le package de sécurité »). Le processus a terminé sur exception avant la première ligne `result`.

Le même exécutable a ensuite été lancé avec `--protocol-selection` : **PASS, code 0**. Il vérifie notamment le refus du proxy de profil `127.0.0.1`, l'ordre des endpoints et un socket TCP de sélection en boucle locale. Il n'effectue ni négociation TLS ni admission et ne mesure aucun débit.

| Cas | Ouverture | Réception client → serveur | Réception serveur → client | Réplications valides |
|---|---:|---:|---:|---:|
| TLS direct | non obtenue | non obtenue | non obtenue | 0 |
| WSS direct | non exécutée | non obtenue | non obtenue | 0 |
| TLS CONNECT | non exécutée | non obtenue | non obtenue | 0 |
| WSS CONNECT | non exécutée | non obtenue | non obtenue | 0 |

Les quatre cas ne sont donc pas comparables et aucune conclusion de performance ne peut être tirée. L'échec observé concerne le serveur de fixture ; il ne démontre pas une défaillance du serveur ou du client VPN en exploitation.

## Suite proposée à Robert

Le projet existant `windows/client/HttpConnect.Tests/Program.cs` fournit un serveur TLS Node/OpenSSL sur `127.0.0.1` avec clé et certificat synthétiques transmis en mémoire. Il constitue une piste pour remplacer le serveur Schannel de la fixture sans modifier les contrôles du client ; son ancien test est historique et ne constitue pas une preuve de performance de ce lot. Adapter ce serveur pour le sous-protocole WSS, les deux directions et les mesures cadrées, puis reconstruire et exécuter dans un périmètre qui autorise une nouvelle construction. Il faudra conserver la validation de certificat, la CRL, l'épinglage et la distinction entre ouverture de primitive et admission VPN. Aucun nettoyage des artefacts de ce lot n'a été réalisé, conformément à la mission.
