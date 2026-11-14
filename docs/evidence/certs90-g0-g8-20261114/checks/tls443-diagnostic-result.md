# Sidecar TLS 443 — préparation, 14 novembre 2026

Statut : **préparé localement, non exécuté sur les VM, non qualifié**. Aucun moteur, grant, configuration VPN ou certificat réel n'a été modifié. Aucun commit.

## Actualisation CryptoAPI

Le sidecar utilise désormais directement `kvp_transport_quic::windows_chain::verify(&client)` avant écoute, après validation WebPKI du client connu, de la CA épinglée et de la CRL de base. Le lancement PowerShell du premier candidat a été retiré. `Endpoint.accept` ne vérifie pas la CRL delta par handshake : le contrôle CryptoAPI préalable ne doit pas être interprété comme tel. Les preuves SYSTEM des deux nouveaux certificats et la réparation de la tâche CRL ont été signalées par le responsable ; elles n'ont pas été vérifiées dans ce lot.

Archives actualisées : `lab/ssl-tls/artifacts/tls443-server-cryptoapi-win-x64.zip` et `lab/ssl-tls/artifacts/tls443-probe-cryptoapi-win-x64.zip` ; empreintes dans `tls443-cryptoapi-hashes.txt`. Les deux anciennes archives sont conservées mais ne sont pas le candidat actualisé. Compilation Rust et 3 tests ciblés réussis (`tls443-cryptoapi-build.txt`, `tls443-cryptoapi-tests.txt`), dont refus de DER invalide par CryptoAPI ; contrat de la sonde publiée réussi. Les 2 et 193 fichiers respectifs des nouvelles archives correspondent à leurs sources par SHA-256. Aucune recette VM ni validation native de révocation n'est revendiquée.

- Serveur : `crates/kvp-server/src/bin/kvp-tls443-diagnostic.rs`. CNG LocalMachine/My, trois empreintes DER publiques imposées, CRL base obligatoire, prévalidation client Windows chaîne/révocation en ligne, listener fixe `198.18.10.1:443`, seul pair `198.18.10.2`, TTL 1–300 secondes et `accept(&[], ...)`. Aucun fabric ou politique.
- Sonde : `lab/ssl-tls/Tls443Probe/`, LocalSystem et `LocalMachine/My`, chaîne Windows en ligne, pin serveur et CA, TLS 1.3 et ALPN, nonce KVP3, lecture du refus ; variantes pin historique fourni explicitement, ALPN erroné, TLS 1.2 et certificat client absent.
- Mode d'emploi et limites : `lab/ssl-tls/TLS443-DIAGNOSTIC-README.md`. Attention : la CRL delta n'est pas prise en charge par rustls-webpki ; contrôle Windows préalable et limites de validité décrits dans le mode d'emploi.

Vérifications : `cargo build --locked --offline -p kvp-server --bin kvp-tls443-diagnostic`, puis `cargo test --locked --offline -p kvp-server --bin kvp-tls443-diagnostic` : compilation et 2 tests de contrats réussis. `cargo test --locked --offline -p kvp-transport-quic --test tls_tcp unauthorized_hub_is_rejected -- --exact` : 1 test réussi avec PKI synthétique, socket local, et grant pour un autre hub. `dotnet publish lab/ssl-tls/Tls443Probe/Tls443Probe.csproj -c Release -r win-x64 --self-contained true` et le `--contract-test` du binaire publié : réussis. Le binaire serveur lancé sans arguments a refusé l'exécution. Les journaux sont `tls443-*.txt`.

Les archives initiales `lab/ssl-tls/artifacts/tls443-server-win-x64.zip` et `lab/ssl-tls/artifacts/tls443-probe-win-x64.zip` sont accompagnées de `tls443-artifact-hashes.txt`. Tous leurs fichiers ont été comparés par SHA-256 à leur source (2 et 193 entrées), sans certificat ni fichier de clé dans les archives. Les binaires et paquets ne constituent pas une preuve native de handshake, de révocation delta à chaud ou de tunnel VPN.
