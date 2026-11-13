# Pair QUIC L3 Speed8 — LAB_ONLY

Prototype limité à **KVP-MCTRL-LAB**, Hyper-V SMBIOS `28A326A2-2BB1-4480-899E-71825C2B9405`. Il écoute `198.18.10.1:4438/UDP`, TLS 1.3 mTLS, ALPN `kermaria/3`, une session, un flux bidirectionnel et une politique valable au maximum une heure. Il présente le certificat `LocalMachine\My` de SHA-256 `0C8BACC480A5A45C9DBCF52F6335456BEB4947038C45BA7EC9900BCEDA99D37B`, sans exporter sa clé. Le certificat client doit correspondre à `F2BBBD5B73E5D6CE53411AC313B0F373FD34187BC91B0D94B19CE5F76668DCD0`. Racine `LocalMachine\Root` épinglée `FEB7EFCD197400543841FCAD35AECD4E115BC6EBCD2D0098531713A2ECA74319`. Les chaînes serveur et client doivent aboutir à cette racine et leurs CRL doivent être vérifiables en ligne ; elles sont revérifiées toutes les 30 secondes pendant la session. L'échec ferme la session.

Le relais crée un adaptateur Wintun à nom et GUID aléatoires, vérifie l'absence de collision puis utilise `WintunIpConfigActive` pour ajouter `10.254.88.1/30` dans le magasin actif. Celui-ci crée la route directement connectée ; aucune passerelle, DNS, route par défaut ou NAT n'est configuré. La configuration est retirée à l'arrêt normal avant fermeture de l'adaptateur. Une interruption forcée ou une erreur de nettoyage exige une vérification manuelle ; le journal indique l'index et le nom de l'adaptateur. Les paquets sont limités aux deux IPv4/MAC configurées, IPv4 sans options ni fragments, MTU 1500 ; le codec KVP existant encadre les trames. Les compteurs JSON `counters` sont cumulés toutes les cinq secondes, en octets IP et trames acceptées, et ne prouvent pas à eux seuls la réception applicative par l'autre OS.

## Compiler et tester

Depuis la racine du worktree :

```powershell
dotnet build lab/speed8-quic-peer/Speed8Peer.csproj -c Release
dotnet run --project lab/speed8-quic-peer/Speed8Peer.csproj -c Release --no-build -- --self-test
dotnet publish lab/speed8-quic-peer/Speed8Peer.csproj -c Release -r win-x64 --self-contained true -o lab/speed8-quic-peer/publish
```

Le test utilise des certificats de fixture non CA en mémoire, sans réseau, sans pilote et sans preuve de connectivité. Le publish inclut le runtime .NET 10 ; la prise en charge QUIC/MsQuic de Windows reste nécessaire sur la VM. Fournir séparément `wintun.dll` officiel AMD64 0.14.1 ; son SHA-256 doit être `E5DA8447DC2C320EDC0FC52FA01885C103DE8C118481F683643CACC3220DAFCE`. Aucun téléchargement ou certificat n'est inclus.

## Politique et signature native

Dans un dossier local protégé sur le contrôleur, créer le JSON UTF-8 **sans BOM**, sur une seule ligne ou non. `Organization` et `Hub` doivent correspondre au profil client ; les autres valeurs ci-dessous sont imposées. L'expiration est un timestamp Unix UTC, strictement futur et au maximum 3600 secondes après le démarrage et chaque admission. Ne pas stocker de clé privée dans ces fichiers.

```powershell
$peerDir = 'C:\KVP-Speed8' # dossier de laboratoire protégé choisi par le parent
$peerExe = Join-Path $peerDir 'Speed8Peer.exe'
$policyPath = Join-Path $peerDir 'policy.json'
$signaturePath = Join-Path $peerDir 'policy.sig'
$policy = [ordered]@{
  Mode = 'LAB_ONLY'
  GuestUuid = '28A326A2-2BB1-4480-899E-71825C2B9405'
  Organization = 'lab-org' # à faire correspondre au profil effectif
  Hub = 'lab'              # à faire correspondre au profil effectif
  Revision = 1
  ClientMac = '028800000002'
  PeerMac = '028800000001'
  Port = 801
  Vlan = 88
  PeerIp = '10.254.88.1'
  ClientIp = '10.254.88.2'
  ClientSha256 = 'F2BBBD5B73E5D6CE53411AC313B0F373FD34187BC91B0D94B19CE5F76668DCD0'
  ExpiresAtUnixSeconds = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() + 3500
}
[IO.File]::WriteAllText($policyPath, ($policy | ConvertTo-Json -Compress), [Text.UTF8Encoding]::new($false))
& $peerExe --sign $policyPath $signaturePath
```

`--sign` vérifie le périmètre exact avant de signer les octets du fichier avec SHA-256 RSA PKCS#1 ou ECDSA P1363. Il refuse d'écraser la signature. L'identité VM et le certificat machine sont contrôlés ; l'identité du processus doit avoir accès à la clé native (une tâche SYSTEM peut être nécessaire). Protéger les répertoires et fichiers par ACL ; une ancienne politique encore valide peut être rejouée, la révision n'est pas un compteur persistant anti-rejeu.

Pour le garde-fou signé du client, créer séparément un fichier UTF-8 sans BOM contenant les claims `Mode`, `ProfileHash`, `Organization`, `Hub`, `GuestSmbiosUuid`, `NotBefore`, `ExpiresAt`, `ControllerSha256` tels qu'attendus par `SignedLabL3Authorization`. `ProfileHash` doit être calculé par le code de l'Agent sur le profil effectif ; `GuestSmbiosUuid` est celui de la VM **cliente**. Puis :

```powershell
& $peerExe --sign-envelope (Join-Path $peerDir 'client-claims.json') (Join-Path $peerDir 'client-authorization.json')
```

La sortie est une enveloppe JSON avec `Payload` et `Signature` en base64 ; RSA PKCS#1 ou ECDSA P1363. La commande contrôle les claims, leur expiration (24 h maximum) et le pin du contrôleur, mais ne peut vérifier que le hash correspond au profil effectivement déployé sur la VM cliente. Elle refuse d'écraser la sortie.

## Exécution

Sur la VM contrôleur uniquement, dans une session élevée avec accès à la clé et aux CRL :

```powershell
& $peerExe LAB_ONLY $policyPath $signaturePath (Join-Path $peerDir 'wintun.dll')
```

Pour diagnostiquer une connexion, `session_stage` indique notamment `accept_tls`, `tls_accepted`, `client_chain_recheck`, `accept_stream`, les étapes `admission_*`, puis `relay_running`. `tls_client_validation` indique notamment la présence du certificat, le pin, `expectedClientNameMatches`, le résultat de chaîne, les indicateurs TLS et les codes de chaîne. Le certificat client doit contenir le SAN DNS exact `KVP-SPEED8-CLI.lab.home.bzh` : joker et repli CN refusés. Le seul indicateur TLS `RemoteCertificateNameMismatch` peut être compensé par ce contrôle explicite, uniquement si le pin et une nouvelle validation de chaîne avec CRL en ligne réussissent ; toute autre erreur TLS est refusée. La présence effective du SAN dans le certificat natif doit être vérifiée sur le banc. `session_error` indique l'étape, les types d'exception et, pour les refus propres au relais, un code de raison borné. Les messages d'erreur TLS/OS et les certificats ne sont pas journalisés. `certificate_chain_rejected` indique les codes de chaîne client ou serveur ; un échec avant le callback peut ne produire que `accept_tls` et le type d'exception.

Le journal `adapter_ready` indique que l'IP est configurée ; `listening`, puis `admitted` et les compteurs indiquent les étapes franchies. Arrêter proprement par Ctrl+C ; pour une tâche SYSTEM non interactive, créer le témoin suivant, vérifié chaque seconde :

```powershell
New-Item -ItemType File -Path ($policyPath + '.stop') -ErrorAction Stop
```

Attendre la fin du processus, puis vérifier l'absence de l'adresse `/30` et de l'adaptateur annoncé. Le parent retire le témoin avant tout redémarrage ; un témoin préexistant provoque un arrêt immédiat. Protéger le dossier de la politique contre les écritures non autorisées. Vérifier séparément la disponibilité des CRL, le nom DNS du certificat serveur, l'accès réseau UDP 4438 et les règles pare-feu du banc. Aucune règle de pare-feu n'est créée par cet outil. Tester les pings et TCP dans les deux sens depuis les OS ; ces essais restent à réaliser par le parent.

Au moment de la réalisation, `QuicTransportActive.ValidateEndpoint` refuse `198.18.0.0/15` : le profil client a besoin de l'adaptation LAB_ONLY signée réalisée séparément. Une compilation ou un ACK KVP3 ne démontre ni le trafic OS ni la validité de cette adaptation. Aucun serveur distant, certificat réel ou pilote n'a été utilisé pour les tests locaux de ce dossier.
