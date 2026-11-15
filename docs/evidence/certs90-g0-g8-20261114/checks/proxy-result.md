# G6 HTTP CONNECT — 14 novembre 2026

Statut : **partiel, non qualifié VPN**. Lot non commité, branche `feat/ssl-tls-primary-20261114`, base initiale `1a6bfdb8`.

## Sources

- `windows/client/Kermaria.Agent/HttpConnectProxy.cs` : CONNECT explicite sans découverte ni authentification, cible IPv4:port exacte, réponse bornée à 8192 octets et délai/annulation. Le code 407 est refusé explicitement ; les autres réponses non 200 sont refusées.
- `windows/client/Kermaria.Agent/ActiveTransport.cs` : paramètre optionnel au transport TLS existant. La négociation TLS/validation existante est conservée après CONNECT ; l'appel sans option reste direct.
- `windows/client/HttpConnect.Tests/` : tests locaux ciblés, dont véritable proxy TCP loopback et serveur Node/OpenSSL TLS 1.3. Certificat et clé synthétiques éphémères créés en mémoire pour le seul banc, sans fichier de clé ; TLS testé avec épinglage du certificat synthétique.

## Vérifications

- `dotnet run --project windows/client/HttpConnect.Tests/HttpConnect.Tests.csproj -c Release` : réussi, voir `proxy-tests.txt`. Échange TLS 1.3, cible CONNECT exacte, absence d'en-tête d'autorisation, refus 407/403, limite d'en-têtes, EOF, délai et annulation ; rejet d'en-tête replié sur flux contrôlé.
- `dotnet run --project windows/client/L3ActiveTransport.Tests/L3ActiveTransport.Tests.csproj -c Release` : réussi, voir `proxy-agent-tests.txt` ; compilation ciblée de l'agent incluse, validation locale d'adresses et d'identité de carte.
- `git diff --check` : réussi.

Un premier banc Schannel a échoué car la plateforme refuse une clé serveur éphémère ; `proxy-diagnostic.txt` conserve l'erreur. Le serveur OpenSSL du banc ne modifie pas les certificats réels. Pour le cas d'en-tête replié, une réponse envoyée sur loopback avec un espace initial a été reçue sans cet espace ; la cause n'est pas déterminée. Le cas est testé sur un flux contrôlé, pas revendiqué comme preuve réseau de ce refus.

## Limites d'intégration

Le paramètre optionnel n'est pas exposé dans le profil ni passé par `L3ActiveSession` : aucune activation de proxy n'est possible par configuration dans ce lot. Avant exposition, intégrer l'adresse du proxy à la sélection de l'interface physique, aux exclusions de routes et aux contrôles de conflit des sessions gérées ; vérifier aussi l'autorisation et la validation du profil. Ces chemins exigent des modifications hors périmètre confié. Aucun proxy authentifié, WPAD, WSS données, tunnel VPN, preuve mTLS ni recette native n'est revendiqué. Aucun test sur VM ou production.
