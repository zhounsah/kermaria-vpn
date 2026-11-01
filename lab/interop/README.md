# Interopérabilité QUIC Windows/Rust — LAB_ONLY

Le banc lance sur la boucle locale Windows un serveur Rust utilisant `kvp-transport-quic` et le client `QuicTransportLab` de l'agent. Il génère une autorité et des certificats propres à chaque essai, sert une CRL signée par HTTP sur `127.0.0.1`, et vérifie séparément le chemin de certification Windows. Le serveur applique sa liste d'admission certificat/organisation/hub et envoie le second octet d'admission comme le service Rust. Il attend une trame de 64 octets `42`, répond `43` et reçoit `44` avant arrêt. Un deuxième essai inscrit le certificat serveur dans une CRL distincte : Windows confirme le statut `Revoked` et la connexion est refusée. L'accès HTTP à la CRL est compté dans les deux essais.

Exécution depuis la racine du dépôt :

```powershell
./lab/interop/run.ps1
```

Le script attend Rust 1.88.0, les dépendances Cargo déjà en cache, .NET 10 et la chaîne llvm-mingw du laboratoire ; `-LlvmBin` et `-RustToolchain` permettent de choisir des outils déjà installés. Les fichiers DER et la clé privée du serveur sont créés dans un dossier temporaire hors dépôt, puis supprimés. MsQuic/Schannel ayant refusé une clé client purement éphémère, une clé CNG unique est créée dans le profil de l'utilisateur pour l'essai et supprimée à la fin ; aucun certificat n'est installé dans un magasin de confiance. Une interruption brutale du processus peut nécessiter le retrait manuel du dossier ou de la clé temporaire `KVP-Interop-LAB-*` après vérification.

## Résultat constaté le 1er novembre 2026

Sur Windows 10.0.26300, .NET 10.0.14, MsQuic 2.5.11.159415436 et Rust 1.88.0, `run.ps1` a réussi : handshake TLS 1.3/mTLS, ALPN `kermaria-lab/2`, validation CRL, deux admissions et échange bidirectionnel de trames ; le certificat serveur révoqué a été refusé. Contrôle final : aucun dossier `kvp-interop-lab-*` ni clé CNG utilisateur `KVP-Interop-LAB-*` observé. Le premier essai avec une clé client purement éphémère avait échoué avant le handshake, puis un essai utilisant une clé CNG RSA trop courte a échoué avec `DecryptError` ; le banc final crée une clé RSA 2048 bits.

Empreintes SHA-256 des sources et binaires exécutés à la révision `d1993d0` :

| Élément | SHA-256 |
|---|---|
| `interop_server.rs` | `70a2902f23e04c4765b41ed26cee051be9ada92a94c9344f599a5848874de8ca` |
| `Program.cs` | `7e681556f436bde7d401a10ffe75eefb9ad5458324f0fd329f4bb02338e6034c` |
| `QuicTransportLab.cs` | `29b6606b9fc0a402d2eac89ff9c48fdfb9b657a0948c69cd89faef0c1435334b` |
| `interop_server.exe` | `5c4b0cb4801fda91965edc2e1414eafc757b65039b2cbf9997b8bc2b835de2f4` |
| `Interop.dll` | `80f2aad58d118ad8d02c2ec152aa8d2afabedf368232c719716f15b6fb56cd9e` |

Cette preuve concerne le transport sur un seul Windows, avec un serveur Rust de test utilisant les fonctions de transport du produit. Elle ne valide ni le serveur de politique complet, ni le service SCM, ni le pilote NDIS, ni un adaptateur, ni ARP ou ping entre deux VM. La fermeture et la révocation en cours de session ne sont pas qualifiées. Les URL CRL sont contrôlées par la PKI du banc et limitées à loopback ; le client générique ne contrôle pas la destination des URL présentes dans un certificat.

## Serveur de politique réel sous WSL

`./lab/interop/run-full-wsl.ps1` construit et lance le vrai binaire `kvp-server-lab` dans WSL. Une politique LAB_ONLY Ed25519 v2 fraîche lie le certificat client à `lab-org`, au hub `lab`, au port 1, au VLAN virtuel 10 et à la MAC source `02:00:00:00:00:01`. Le serveur ouvre son véritable journal anti-rejeu HMAC sous Unix. Le client .NET Windows établit la session avec la même PKI et la CRL HTTP locale que ci-dessus. Il envoie une trame avec la MAC attendue, puis une trame avec une autre MAC ; une seconde tentative demande `org-other`.

La preuve du 1er novembre 2026 figure dans [evidence-full-wsl.txt](evidence-full-wsl.txt) : `session_open` sur le port 1, `frame_refused` pour la trame rejetée et `session_refused` pour la demande étrangère. Le client ne retourne un endpoint qu'après les deux admissions. La preuve de port et de refus de MAC est celle du moteur Linux ; elle ne démontre pas que la première trame a été livrée à un autre client. Le contrôle final n'a observé ni serveur/relais actif, ni dossier temporaire du banc, ni clé CNG du banc.

Le journal Windows de `kvp-server-lab` n'étant pas développé, le serveur tourne sous WSL. Le relais utilise UDP loopback côté Windows et côté WSL, avec un transport TCP encadré sur le transfert localhost WSL ; l'infrastructure virtuelle interne de WSL peut intervenir. Ce test établit l'interopérabilité des protocoles et de la politique, pas un chemin UDP QUIC natif de bout en bout, une capacité serveur Windows, ni un échange entre deux VM. L'essai [précédent](evidence-full-wsl-forwarding-failure.txt) a rencontré un refus de connexion pendant la mise en place du transfert localhost WSL ; le relais effectue désormais des tentatives bornées à huit secondes. Aucune modification du réseau HOME.BZH, du magasin de confiance, ni installation ou chargement de pilote n'a été effectué.

Le serveur exécuté, construit avec cargo 1.93.1 et Python 3.14.4 à partir de l'arbre moteur `293f527`, avait l'empreinte SHA-256 `c308e5809f9bfd8ce4e1d36346fe8a1c2977ec834796cc4357dcc57d257d16f7`. Les empreintes des sources de l'essai étaient `411e080e8975dece6e0feb46f71f6c756ca26e97428e317727788a2cd4960bf0` pour `Program.cs`, `d2fd1af422f14d5c1ef4ec93f13014bfc952abc91c66dad3e2f46e3d0bea5c71` pour `FullServerRelay.cs` et `2f2ca23beb3df90277b1d532fe6b7b9411abdb1992af03ca2c0c3170402afd5b` pour `full_server_wsl.py`.

La [répétition KVP3](evidence-full-wsl-v3.txt), après le commit client `b299e14` et serveur `79faf94`, a établi le même chemin Windows .NET ↔ relais loopback Windows/WSL ↔ serveur Rust complet. Le client a exigé ALPN `/3`, reçu une réponse de politique après réservation, vérifié MAC `02:00:00:00:00:01`, port `1` et VLAN `10`, puis le serveur a journalisé `session_open`, `frame_refused` et `session_refused` pour l'organisation étrangère. Un premier essai avait échoué avant QUIC pendant la connexion du relais TCP Windows↔WSL ; les deux répétitions suivantes ont réussi. Cette preuve ne couvre toujours pas un second client, le NDIS Windows ou un réseau de VM. Empreintes SHA-256 : `Program.cs` `22081F9C09BF76B2CDBB94CE161012100030B6EF5BADED4DB2AEFA01EB953484`, `QuicAdmissionV3Lab.cs` `78C421F2A936F9A473F1C7E10532F7160E995FBFC929A9F294E42680D20455D2`, `QuicTransportLab.cs` `16C0A08BB469C599EA97B547E619778686A7F94F216AD19EDD3BA05E7E500CAA`, transport Rust `E71B46D2A120138C1AB61F5201C4F101EB1A8FB65925AEA30919CB43985033C8`, serveur Rust `31D89B243B2B7B8BB514BAC79488582B88F42889525F4308503FF095FB9DF3D2`, `Interop.dll` `654A105C1D83E2021B83D3F23321DFC3F99C27B51DFE6670AA238A257A928E61` et `kvp-server-lab` `71D0871CE0DC7407768253A9D03B9388991E2128904D9A94C76AF3D2767A158B`. Contrôle après essai : zéro serveur actif, zéro dossier temporaire et zéro clé CNG du banc.

## Pompe de trames avec faux IOCTL

Le troisième scénario de `run.ps1` passe maintenant par `SessionOrchestratorLab` : identité PnP fictive, BIND, double admission QUIC réelle, bail KVA1/KVR0 fictif, pompe `DriverFrameEndpointLab`/`FrameBridgeLab`, puis révocation KVX1 et fermeture. Un faux `IDriverControlIoLab` fournit une trame `42` via KVK1/TX, reçoit `43` via KVK1/RX puis fournit `44` ; le serveur Rust confirme cet aller-retour. [La trace antérieure](evidence-bridge.txt) concerne la pompe avant raccord à l'orchestrateur. Les faux IOCTL ne touchent aucun périphérique : ce scénario valide l'ordre et le transport QUIC sur loopback, sans prouver NDIS, SCM ou un tunnel entre deux Windows.

À la révision `42e159c`, `run.ps1` a réussi les trois scénarios ; [la sortie capturée](evidence-orchestrator.txt) inclut l'aller-retour `42/43/44` avec admission, bail fictif et révocation. Empreintes SHA-256 exécutées : `Program.cs` `043C3627F764628DDF3E9B6EE065852C494BEBAF1B1D3AFB49B5109C9A3CC5A1`, `BridgeInteropControlLab.cs` `A18D8E0A038E54078A9B6E8A1E03B985A400B70B35D91B0CF6345278C42B223C`, `SessionOrchestratorLab.cs` `CFED51EF0079BEC5B12D8D1971DD38074BC6D7160F2EE84A9C706F5145C76CD4`, `Interop.dll` `7335FB6ACB084C33A4511B7C97DE4C683BF0D46E488CA159D408697A74DA8AA4` et `interop_server.exe` `5C4B0CB4801FDA91965EDC2E1414EAFC757B65039B2CBF9997B8BC2B835DE2F4`. Le contrôle après exécution a trouvé zéro dossier temporaire et zéro clé CNG du banc. Aucun pilote, service SCM ou VM de recette n'a été lancé.
