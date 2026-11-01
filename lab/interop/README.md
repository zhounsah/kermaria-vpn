# Interopérabilité QUIC Windows/Rust — LAB_ONLY

Le banc lance sur la boucle locale Windows un serveur Rust utilisant `kvp-transport-quic` et le client `QuicTransportLab` de l'agent. Il génère une autorité et des certificats propres à chaque essai, sert une CRL signée par HTTP sur `127.0.0.1`, et vérifie séparément le chemin de certification Windows. Le serveur applique sa liste d'admission certificat/organisation/hub et envoie le second octet d'admission comme le service Rust. Il attend une trame de 64 octets `42`, répond `43` et reçoit `44` avant arrêt. Un deuxième essai inscrit le certificat serveur dans une CRL distincte : Windows confirme le statut `Revoked` et la connexion est refusée. L'accès HTTP à la CRL est compté dans les deux essais.

Exécution depuis la racine du dépôt :

```powershell
./lab/interop/run.ps1
```

Le script attend Rust 1.88.0, les dépendances Cargo déjà en cache, .NET 10 et la chaîne llvm-mingw du laboratoire ; `-LlvmBin` et `-RustToolchain` permettent de choisir des outils déjà installés. Les fichiers DER et la clé privée du serveur sont créés dans un dossier temporaire hors dépôt, puis supprimés. MsQuic/Schannel ayant refusé une clé client purement éphémère, une clé CNG unique est créée dans le profil de l'utilisateur pour l'essai et supprimée à la fin ; aucun certificat n'est installé dans un magasin de confiance. Une interruption brutale du processus peut nécessiter le retrait manuel du dossier ou de la clé temporaire `KVP-Interop-LAB-*` après vérification.

## Résultat constaté le 1er novembre 2026

Sur Windows 10.0.26300, .NET 10.0.14, MsQuic 2.5.11.159415436 et Rust 1.88.0, `run.ps1` a réussi : handshake TLS 1.3/mTLS, ALPN `kermaria-lab/2`, validation CRL, deux admissions et échange bidirectionnel de trames ; le certificat serveur révoqué a été refusé. Contrôle final : aucun dossier `kvp-interop-lab-*` ni clé CNG utilisateur `KVP-Interop-LAB-*` observé. Le premier essai avec une clé client purement éphémère avait échoué avant le handshake, puis un essai utilisant une clé CNG RSA trop courte a échoué avec `DecryptError` ; le banc final crée une clé RSA 2048 bits.

Empreintes SHA-256 des sources et binaires exécutés :

| Élément | SHA-256 |
|---|---|
| `interop_server.rs` | `70a2902f23e04c4765b41ed26cee051be9ada92a94c9344f599a5848874de8ca` |
| `Program.cs` | `7e681556f436bde7d401a10ffe75eefb9ad5458324f0fd329f4bb02338e6034c` |
| `QuicTransportLab.cs` | `29b6606b9fc0a402d2eac89ff9c48fdfb9b657a0948c69cd89faef0c1435334b` |
| `interop_server.exe` | `5c4b0cb4801fda91965edc2e1414eafc757b65039b2cbf9997b8bc2b835de2f4` |
| `Interop.dll` | `80f2aad58d118ad8d02c2ec152aa8d2afabedf368232c719716f15b6fb56cd9e` |

Cette preuve concerne le transport sur un seul Windows, avec un serveur Rust de test utilisant les fonctions de transport du produit. Elle ne valide ni le serveur de politique complet, ni le service SCM, ni le pilote NDIS, ni un adaptateur, ni ARP ou ping entre deux VM. La fermeture et la révocation en cours de session ne sont pas qualifiées. Les URL CRL sont contrôlées par la PKI du banc et limitées à loopback ; le client générique ne contrôle pas la destination des URL présentes dans un certificat.
