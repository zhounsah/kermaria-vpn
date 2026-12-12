# Mesures des transports .NET en boucle locale — 12 décembre 2026

**Verdict actuel : les quatre variantes ont transféré les données prévues dans les deux sens en fixture locale.** Deux séries distinctes ont chacune fourni quatre répétitions par variante, après un échauffement : une série libre et une série cadencée à environ 46 Mbit/s. Ce résultat porte sur des primitives de transport et leur cadrage, sans admission ni tunnel VPN. Les mesures d'ouverture ne sont pas des latences aller-retour du réseau.

## Reprise avec serveur Node/OpenSSL

Exécution du 12 décembre, 20 h 49–20 h 55 UTC, depuis le même worktree et la branche `codex/vpn1212-robert-client-transports`, après le commit `39d6faa6`. Windows 10.0.26300, SDK .NET 10.0.405, runtime .NET 10.0.16, Node v24.19.0. La seule reconstruction incrémentale autorisée du projet `Kermaria.Agent.Tests`, avec `--no-restore` et le répertoire d'artefacts de ce worktree, a réussi en configuration Debug : **0 erreur, 0 avertissement**. `node --check` a réussi. `DOTNET_GENERATE_ASPNET_CERTIFICATE=false` était défini pour la construction et les deux exécutions. Aucun certificat n'a été installé ou approuvé par le harnais ; clé et certificat de fixture sont transmis au processus Node par son entrée standard et restent en mémoire.

Le serveur Node/OpenSSL et le relais CONNECT écoutent uniquement sur `127.0.0.1`. La préparation, chronométrée séparément, comprend le démarrage du processus de fixture et, le cas échéant, l'écoute du proxy ; elle ne compte pas dans l'ouverture. L'ouverture mesure TCP, éventuel CONNECT, TLS 1.3 et, pour WSS, l'upgrade. Le client conserve la politique de chaîne du produit, la vérification du nom, l'épinglage et la vérification d'ALPN. La politique de chaîne utilise la révocation en ligne et une CRL de fixture ; l'appel applicatif de vérification de révocation fraîche et l'admission ne sont pas exécutés.

TLS direct utilise un `SslStream` de test avec la politique et l'épinglage du client ; WSS utilise `WssDataTransport.OpenSocketAsync`, le vrai `WebSocketDataStream` et son callback de socket ; CONNECT utilise `HttpConnectTunnel.EstablishAsync`. Les deux utilisent `QuicFrameCodecLab`. Le pair est une fixture Node, pas le moteur serveur du produit. Les points d'entrée actifs `TlsTransportActive.ConnectAsync` et `WssDataTransport.ConnectViaAsync` ainsi que le profil proxy refusent les adresses de boucle locale ; ils n'ont pas été modifiés ni considérés comme admis. Il ne s'agit pas d'une recette native A/B/A, d'un VPN connecté ni d'une preuve de révocation de session.

Chaque sens transfère **8 192 trames de 1 400 octets, soit 11 468 800 octets de charge utile reçue**, en lots de 32. Le pair Node vérifie chaque trame montante et acquitte sa réception ; le client .NET vérifie chaque trame descendante. La même charge répétée détecte l'altération mais pas la permutation de trames identiques. Le débit est calculé sur la charge utile effectivement reçue, hors en-têtes TLS, WSS, TCP et cadrage. Le chronomètre montant inclut l'acquittement par le canal local du processus ; celui descendant inclut la commande locale de départ. Le sens montant et le sens descendant sont séquentiels, non simultanés. L'ordre des variantes tourne entre répétitions.

La série libre transfère le volume aussi vite que possible, puis attend jusqu'à une fenêtre totale d'environ trois secondes par sens : le transfert actif ne dure que 13 à 127 ms. La série cadencée active `KVP_LOOPBACK_PACE_MS=2000` : lecture montante et émission descendante sont volontairement réparties sur environ deux secondes. Les fenêtres complètes observées vont de 2,9986 à 3,0012 s ; elles incluent donc un temps inactif. Le débit cadencé est imposé par la fixture, il ne mesure pas un maximum. Les temps d'ouverture restent distincts des transferts dans les deux séries.

La relecture indépendante de Robert a vérifié les seize résultats de chaque série, quatre par variante, hors échauffement. Chaque débit retranscrit correspond aux 11 468 800 octets reçus et à la durée active du sens concerné. Les sorties privées `results-node.jsonl` et `results-node-paced.jsonl` ont pour SHA-256 respectifs `C58D988EB38C902FDFB3E4128F50C47E5BEC0E47D139D4A079E4068053CC6998` et `1F10FFD8D1CEBFC7E8EFCC08CB8AB5492EE2E36BEFD7810F6C27256D42E79A8C`. Les fichiers bruts restent dans le checkout Planck. La lecture des magasins utilisateur du poste après le premier message de la CLI a retrouvé uniquement le certificat de développement ASP.NET Core déjà daté du 31 août 2026 dans le magasin personnel.

## Synthèse des mesures

Médianes des quatre répétitions, échauffements exclus. Mbit/s décimaux ; préparation et ouverture en millisecondes. Les colonnes de la série libre mesurent les rafales courtes ; les colonnes cadencées mesurent le volume reçu sur environ deux secondes et sont plafonnées volontairement.

| Variante | Préparation libre | Ouverture libre | Montant libre | Descendant libre | Ouverture cadencée | Montant cadencé | Descendant cadencé |
|---|---:|---:|---:|---:|---:|---:|---:|
| TLS direct | 146,15 | 18,98 | 1 649,45 | 4 735,23 | 18,02 | 45,90 | 46,03 |
| WSS direct | 127,55 | 17,81 | 1 208,23 | 5 216,86 | 16,06 | 45,98 | 46,01 |
| TLS + CONNECT | 170,32 | 28,97 | 1 480,66 | 4 323,20 | 27,77 | 45,87 | 46,03 |
| WSS + CONNECT | 121,79 | 29,23 | 1 084,61 | 3 445,93 | 29,50 | 45,99 | 46,04 |

Sur ces échantillons, la médiane d'ouverture avec CONNECT dépasse celle du chemin direct de 9,99 ms en TLS et de 11,42 ms en WSS dans la série libre ; les écarts correspondants de la série cadencée sont 9,75 et 13,44 ms. Ce sont des observations de boucle locale à quatre répétitions, pas une constante réseau. Les débits libres sont très dispersés, surtout en descendant, et la fixture Node est redémarrée à chaque cas : ils ne permettent pas de conclure à un coût stable ou généralisable de WSS/CONNECT. Le débit cadencé montre uniquement que chaque chemin a reçu le volume prévu à ce rythme imposé.

### Réplications libres

Colonnes : préparation / ouverture en ms, puis débit montant / descendant en Mbit/s. Valeurs arrondies à deux décimales ; chaque ligne représente 11 468 800 octets reçus par sens.

| Variante | Répétition | Préparation | Ouverture | Montant | Descendant |
|---|---:|---:|---:|---:|---:|
| TLS | 1 | 115,15 | 12,50 | 2 256,12 | 4 638,17 |
| TLS | 2 | 164,20 | 33,06 | 1 792,42 | 1 991,79 |
| TLS | 3 | 172,91 | 13,90 | 1 372,63 | 4 832,30 |
| TLS | 4 | 128,11 | 24,05 | 1 506,49 | 7 086,67 |
| WSS | 1 | 126,62 | 15,36 | 1 064,47 | 2 672,45 |
| WSS | 2 | 147,60 | 18,08 | 1 095,23 | 5 425,78 |
| WSS | 3 | 128,48 | 25,70 | 1 321,24 | 6 508,69 |
| WSS | 4 | 107,89 | 17,54 | 1 361,13 | 5 007,94 |
| TLS + CONNECT | 1 | 149,13 | 30,04 | 1 411,33 | 4 716,83 |
| TLS + CONNECT | 2 | 203,95 | 27,89 | 1 036,47 | 3 312,72 |
| TLS + CONNECT | 3 | 170,75 | 25,31 | 2 100,52 | 4 287,10 |
| TLS + CONNECT | 4 | 169,89 | 39,12 | 1 549,98 | 4 359,29 |
| WSS + CONNECT | 1 | 120,98 | 21,11 | 1 295,25 | 4 050,68 |
| WSS + CONNECT | 2 | 222,00 | 36,15 | 724,80 | 2 841,18 |
| WSS + CONNECT | 3 | 122,60 | 27,03 | 918,97 | 2 485,55 |
| WSS + CONNECT | 4 | 108,33 | 31,42 | 1 250,25 | 4 491,21 |

### Réplications cadencées

Même présentation. Les durées actives vont de 1,992 à 2,001 s, arrondies ; ce sont des transferts cadencés, pas des tests de saturation.

| Variante | Répétition | Préparation | Ouverture | Montant | Descendant |
|---|---:|---:|---:|---:|---:|
| TLS | 1 | 143,36 | 23,89 | 45,89 | 46,04 |
| TLS | 2 | 112,89 | 11,29 | 45,90 | 46,01 |
| TLS | 3 | 114,87 | 12,16 | 45,90 | 46,06 |
| TLS | 4 | 115,98 | 24,93 | 45,90 | 46,03 |
| WSS | 1 | 197,44 | 34,55 | 45,97 | 46,02 |
| WSS | 2 | 194,84 | 13,11 | 45,99 | 46,04 |
| WSS | 3 | 114,28 | 15,45 | 45,95 | 45,99 |
| WSS | 4 | 184,81 | 16,68 | 45,99 | 46,01 |
| TLS + CONNECT | 1 | 136,01 | 28,66 | 45,89 | 46,02 |
| TLS + CONNECT | 2 | 116,35 | 24,46 | 45,86 | 46,04 |
| TLS + CONNECT | 3 | 158,66 | 26,88 | 45,88 | 46,04 |
| TLS + CONNECT | 4 | 131,17 | 29,62 | 45,85 | 46,02 |
| WSS + CONNECT | 1 | 110,65 | 21,54 | 45,99 | 46,03 |
| WSS + CONNECT | 2 | 149,13 | 27,32 | 45,98 | 46,04 |
| WSS + CONNECT | 3 | 173,14 | 31,68 | 45,99 | 46,04 |
| WSS + CONNECT | 4 | 128,36 | 38,37 | 45,98 | 46,02 |

## Commandes de reprise et contrôles

Dans les commandes historiques ci-dessous, conserver les variables de cache et chemins absolus, ajouter `$env:DOTNET_GENERATE_ASPNET_CERTIFICATE='false'`, puis remplacer la construction par `dotnet build (Join-Path $root 'windows\client\Kermaria.Agent.Tests\Kermaria.Agent.Tests.csproj') --artifacts-path (Join-Path $scratch 'build') --no-restore --nologo -v minimal`. Le binaire est exécuté depuis la racine du worktree avec `--transport-loopback-benchmark` ; lancer une fois sans `KVP_LOOPBACK_PACE_MS`, puis une fois avec `$env:KVP_LOOPBACK_PACE_MS='2000'`. Les sorties complètes de cette exécution sont conservées sous `windows/client/Kermaria.Agent.Tests/artifacts/transport-loopback/results-node.jsonl` et `results-node-paced.jsonl`, fichiers d'artefacts ignorés par Git ; les résultats nécessaires à la revue sont retranscrits ci-dessus. Chaque sortie comporte 16 résultats mesurés, quatre échauffements et zéro ligne `error`. Le programme peut produire des lignes `error` tout en terminant avec le code 0 : il faut vérifier les résultats, pas seulement le code de sortie. Aucun nettoyage n'a été effectué.

## Historique — première tentative, avant la reprise Node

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
