# Pair logiciel KVP3 — LAB_ONLY

Petit client Windows de laboratoire : une connexion QUIC mTLS, admission KVP3, une trame Ethernet fournie explicitement, puis réception et horodatage UTC des trames pendant 25 secondes au maximum. Aucun pilote, interface ou configuration système n'est modifié. Une réception par le miniport QUAL doit être établie séparément par ses journaux natifs ; ce pair logiciel **ne démontre pas deux clients DATA_TRIAL**, ni une livraison Ethernet Windows à Windows.

## Prérequis

- Windows, .NET 10 et prise en charge QUIC/MsQuic. Compiler depuis la racine du dépôt : `dotnet build lab/tools/kvp3-peer-lab/Kvp3PeerLab.csproj -c Release`. Le projet lie le codec existant `windows/client/Kermaria.Agent/QuicFrameCodecLab.cs` : conserver cette source lors de la compilation. `QuicAdmissionV3PeerLab.cs` reprend la demande et le parseur de `QuicAdmissionV3Lab.cs`, sans sa partie bail noyau.
- Une paire d'adresses IPv4 explicites dans `198.18.0.0/15`, isolée et autorisée par le relais, et son port UDP 4433. La restriction d'adresses ne prouve pas l'isolation.
- Certificat racine du relais dans `LocalMachine\Root`, certificat client B avec sa clé privée accessible au processus dans `LocalMachine\My`, CRL du serveur accessible et valide, nom DNS correspondant au certificat du relais. Les deux empreintes sont les empreintes Windows du magasin, sans espace. Le programme ne fournit ni n'installe certificats ou secrets.
- Relais KVP3 actif avec CRL client imposée, politique signée valide et liaison client B → organisation `lab-org`, hub `lab`, port 2, VLAN et MAC fournis. Le relais vérifie la politique signée ; le client vérifie l'assertion retournée par le relais authentifié, sans vérifier lui-même sa signature Ed25519.
- Trame Ethernet complète, non étiquetée, 14 à 1514 octets, en hexadécimal continu. Les octets 7 à 12 doivent être la MAC B autorisée. L'opérateur choisit une destination et un contenu adaptés au scénario ; aucune réponse n'est garantie.

## Exécution

Après préparation séparée du réseau et des certificats, remplacer les valeurs entre chevrons :

```powershell
dotnet .\lab\tools\kvp3-peer-lab\bin\Release\net10.0-windows\Kvp3PeerLab.dll LAB_ONLY <IP-locale-B> <IP-relais> <nom-TLS> <empreinte-racine> <empreinte-client-B> <MAC-B> <VLAN> <trame-hex>
```

La MAC s'écrit en hexadécimal, avec ou sans `:` ou `-` ; la trame ne contient aucun séparateur. La commande n'imprime aucun certificat ou clé privée, mais la trame reçue est journalisée en hexadécimal : choisir un contenu de laboratoire non sensible. Les lignes JSON `admitted`, `sent`, `received`, `finished` portent chacune `utc`. `sent` prouve l'écriture locale dans QUIC, pas la réception par QUAL. `received` comprend longueur, SHA-256 et trame. Code 0 signifie que la fenêtre d'écoute s'est terminée sans erreur, même sans réponse ; code 1 signifie erreur. Ctrl+C termine l'écoute. Une fermeture distante ou une erreur est signalée en erreur.

TLS 1.3, ALPN `kermaria-lab/3`, chaîne de confiance personnalisée, nom serveur, usage serveur et révocation en ligne sont requis ; aucune erreur de validation ne donne accès. Le parseur vérifie nonce, certificat client, organisation, hub, durée, MAC, port 2 et VLAN avant l'envoi. Le délai est aussi borné par l'expiration annoncée. Le serveur est responsable de la validation du certificat et de la CRL client. Les horloges des deux machines doivent être synchronisées pour corréler les événements.

Vérification locale sans réseau : `dotnet run --project lab/tools/kvp3-peer-lab/Kvp3PeerLab.csproj -c Release -- --self-test`. Ce test exerce le parseur, le rejet d'un nonce altéré et le codec en mémoire ; il ne valide ni TLS/CRL réels ni le relais.

Dans la campagne native du 4 novembre, l'invité A ne disposait pas de `dotnet`. L'orchestrateur a publié `win-x64` autonome avec `dotnet publish lab/tools/kvp3-peer-lab/Kvp3PeerLab.csproj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -o <dossier>` et a placé la DLL Microsoft `msquic.dll` signée à côté de l'EXE. L'exécution dans A a utilisé directement `Kvp3PeerLab.exe` avec les neuf arguments ci-dessus, sans installer de runtime ni de pilote. Les empreintes et journaux de l'essai figurent dans [le résultat natif](../../../docs/PHASE10D_PAIR_LOGICIEL_A_20261104.md).
