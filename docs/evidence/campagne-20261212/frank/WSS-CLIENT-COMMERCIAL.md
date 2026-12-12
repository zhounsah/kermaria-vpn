# Client commercial WSS et HTTP CONNECT · 12 décembre 2026

**Résultat local sur sources.** Le client .NET et le moteur Rust ont échangé des données sur sockets Windows en boucle locale. Le client a sélectionné WSS, traversé un proxy CONNECT limité à cette cible, vérifié le certificat TLS 1.3 et sa révocation, puis utilisé le codec de production KVP4 ou KVP5. Le moteur a utilisé sa publication signée de fixture et son fabric commercial. Un pair Rust TLS/TCP a vérifié la trame reçue puis envoyé la réponse. Le client a vérifié la réponse octet pour octet et rafraîchi la preuve de révocation.

| Scénario | Valeur observée |
| --- | --- |
| Password KVP4, L2 et L3 | Admission sans certificat client, port 2 et révision 1. Trame Ethernet L2 et paquet IPv4 L3 vérifiés dans les deux sens. |
| Certificat KVP5, L2 et L3 | Admission mTLS, port 2 et révision 1. Trame Ethernet L2 et paquet IPv4 L3 vérifiés dans les deux sens. |
| L3 dans les deux modes | Le routeur signé relie deux hubs. Le test vérifie l’IPv4, les MAC réécrites, la décrémentation du TTL et la réponse ARP lorsque sollicitée. |
| Mot de passe erroné | Fermeture à l’admission après négociation WSS. Aucune session ni trame côté moteur pour ce client. |
| Empreinte serveur erronée | Refus TLS avant l’upgrade WSS. Aucune session ni trame côté moteur pour ce client. |

Le proxy enregistre exactement une requête CONNECT et une connexion amont par cas. Sa cible et ses en-têtes concordent. Les clés et l’autorité de politique sont éphémères. Le harnais confirme le retrait de sa clé CNG non exportable et de son journal CRL. Les certificats d’autorité restent dans la confiance locale de la fixture. [Reçu des six cas](wss-commercial-cross.json)

## Export, import et sélection

Le serveur exporte une URI WSS après observation de l’écoute demandée, de sa révision et du certificat effectivement chargé. Une empreinte divergente ou une observation indisponible bloque l’export. La portée d’authentification est héritée de l’écoute principale. Le client impose la revue du transport, de la cible, de l’empreinte et du proxy explicite, puis réutilise la sélection L2/L3. Les profils WSS refusent le repli TLS/TCP ou QUIC. La vérification inclut l’empreinte de la cible, la chaîne, le nom TLS, la révocation et les droits admis.

- La reprise vérifie TypeScript et Vite 7.3.7 sur le panneau d’export, puis `--protocol-selection`, `--commercial-profile-import` et le projet `WssData.Tests`. Les 133 contrôles d’import passent. Le parcours de publication vers un dossier protégé est ignoré sur ce processus non élevé.
- La relève a conservé les six contrôles WPF, trois échanges export/import et le test navigateur de l’export WSS terminés avant redémarrage.
- Le cas Rust d’ajout à chaud vérifie l’empreinte chargée par le moteur via le service d’état et le refus d’un jeton tiers. Le compilateur C# et la fixture d’export TCP/WSS Password et certificat passent. L’export administrateur sur un service installé reste à exercer.
- Le contrôle historique `valid-no-grant` ouvre WSS sur le harnais sans droits et reçoit le refus Rust `Unauthorized`. Il reste distinct de l’essai commercial.

## Reproduction

Windows 11 x64, Rust Windows GNU, .NET SDK 10 et Python 3.12 avec cryptography. Partir de la racine du worktree.

1. Compiler le test serveur avec `cargo test --locked --offline -p kvp-server --lib --no-run`.
2. Compiler `windows/client/WssData.Interop.Tests/WssData.Interop.Tests.csproj` en Release. L’assembly de test produit se nomme `Kermaria.Agent.Tests.dll`.
3. Lancer `python lab/ssl-tls/wss-interop/run_cross.py --commercial --server <exe-de-test-kvp-server> --client <dll-de-test-dotnet> --evidence <recu-json>`.

**Limite de la preuve.** Le harnais appelle le point d’ouverture des sockets avec les paramètres de boucle locale. Le garde d’adresse du chemin produit continue à refuser cette cible. Le trafic vérifié traverse le routeur et le fabric, sans interface TAP, Wintun ni serveur DNS Windows. La distribution des routes et DNS signés du client Password relève du contrat de l’option B et reste ouverte. La qualification native sur installations, la révocation et la reconnexion sur banc, la comparaison à SoftEther et la HA restent ouvertes. Les MSI initiaux 1.0.70 et 1.0.22 précèdent le lot. **NO-GO production.**

## Rejeu du 12 décembre avec les droits de session L3

Après intégration de la nouvelle politique, le cas Password L3 de la fixture historique demandait encore un transit hors paire sans droit signé. Le serveur a fermé le transport. Le rejeu utilise une paire privée /30 et une route /32 avec un résolveur de fixture. Le moteur produit les coordonnées de la session KVP4 réservée. Un processus de test .NET à clé éphémère vérifie la portée et signe avec le code du produit. Le client a reçu la clé publique avant la demande. Le proxy et le transit WSS passent réellement par les sockets de boucle locale.

La commande de reproduction ci-dessus exerce désormais sept scénarios. Le client vérifie les routes et DNS signés et reçoit le paquet de retour. La demande historique sans négociation de droit sur ce même port est refusée avant le premier paquet. Les deux modes certificat, Password L2, le refus de mot de passe et celui d’empreinte restent vérifiés. Les sept clés de fixture sont supprimées. L’import administrateur, le signataire sous LocalSystem, Wintun et la résolution DNS Windows relèvent de la recette native séparée. [Reçu du rejeu](wss-grant-v2-cross.json)
