# 12 décembre 2026 · Annulation WSS et HTTP CONNECT

Le harnais WSS de RDC-07 réutilise le client .NET et l’écouteur Rust sur boucle locale avec PKI de fixture. Windows, .NET SDK 10.0.403, Rust stable GNU Windows, Python 3.12 avec cryptography 47.0.0 en environnement local isolé.

La suite WSS ne compilait plus depuis l’ajout de ClientLanguage au code partagé avec le client. Les anciennes empreintes de fixture incluaient la propriété nulle TlsEndpoints qui est omise depuis 568d39f3. La suite actuelle conserve les pins de la forme sérialisée en vigueur, sans modifier la sérialisation du produit.

Une fois la suite reconstruite, le test CONNECT en attente a observé un délai dépassé côté proxy après annulation de la requête HTTP. La tentative de connexion du pool HTTP rend son propre jeton au callback. Le lien avec le jeton de l’opération WSS ferme maintenant la tentative socket et la négociation TLS en cours quand l’appelant annule. Le témoin à deux secondes échoue si le callback reprend seulement le jeton du pool. Il passe après restauration du lien, ainsi que huit répétitions de la suite complète.

- `dotnet build windows/client/WssData.Tests/WssData.Tests.csproj -c Release -warnaserror` puis exécution de la DLL de test. Contrat de profil en fixture, sockets HTTP réelles pour le callback, WebSocket de données sans TLS pour la suite codec.
- `dotnet build windows/client/WssData.Interop.Tests/WssData.Interop.Tests.csproj -c Release -warnaserror` et `cargo +stable-x86_64-pc-windows-gnu build --offline --locked -p kvp-transport-quic --example wss_interop_deny`. Rejeu de `lab/ssl-tls/wss-interop/run_cross.py` pour `proxy-200`, `proxy-cancel`, `proxy-backpressure` et `live-revoke-server`. Les quatre scénarios passent. Le reçu conserve les résultats, la lecture de CRL et le retrait des clés temporaires.
- `cargo +stable-x86_64-pc-windows-gnu test --offline --locked -p kvp-server --test ssl_tls_fabric --test local_password_tls_loopback`. Douze tests passent, dont WSS mTLS et trames Ethernet bidirectionnelles entre sessions du même hub et refus inter-hub sur politique signée. Deux tests opt-in ignorés. Le client de cette dernière suite est Rust et se connecte directement.

Le proxy et le client C# exercent le porteur WSS avec TLS et CRL. Ce scénario refuse l’admission puisqu’aucun droit n’y est émis. Le moteur commercial du MSI reste limité aux écouteurs TLS/TCP. La recette WSS commerciale avec TAP/Wintun et un proxy d’entreprise exige d’abord une intégration aux admissions du produit.
