# Mise à jour cliente : fondations et contrat proposé

État : bibliothèque expérimentale, non raccordée à un service et sans installation. Aucun endpoint n'est activé. Les tests sont locaux ; aucune communication avec un serveur ni installation Windows n'est démontrée. La mise à jour reste indisponible.

## Échange proposé

Le transport est HTTPS sortant, avec validation TLS et certificat client à clé privée fournis par l'appelant. Les redirections sont interdites par le client créé ici et les réponses sont limitées à 64 Kio. L'URL de consultation est configurée explicitement : aucun chemin serveur n'est supposé. La fonction de lecture accepte un `HttpClient` fourni par l'appelant ; celui-ci doit utiliser ces mêmes exigences, notamment l'absence de redirection.

Une enveloppe JSON contient exactement `payload` et `signature`, tous deux encodés en Base64. `payload` désigne les octets JSON UTF-8 exacts signés avec ECDSA P-256 et SHA-256. La signature est au format IEEE P1363, soit 64 octets `r || s`, pas DER. La clé publique de confiance est fournie localement, jamais par l'enveloppe. Les champs inconnus, absents et dupliqués sont refusés.

Le payload proposé est un ordre unique destiné à un client :

```json
{"schema":"kermaria-update-deployment-v1","clientId":"client-1","deploymentId":"0f38faab-02ad-4c82-bcb5-97a57dbec10a","sequence":7,"version":"1.2.3","notBefore":"2026-11-07T10:00:00Z","expiresAt":"2026-11-07T11:00:00Z","revoked":false,"package":{"url":"https://updates.example/package.msi","size":123,"sha256":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","signature":"BASE64_P1363"}}
```

`sequence` doit dépasser la dernière séquence acceptée du client ; `clientId` doit correspondre exactement ; la fenêtre utilise l'horloge locale et `revoked` doit être faux. L'URL du paquet doit rester sur la même origine HTTPS que celle configurée. La signature de paquet est une signature ECDSA P-256 P1363 sur le condensat SHA-256 brut des octets du paquet ; sa clé de confiance est fournie localement. La taille et le condensat du flux sont vérifiés avant tout usage éventuel.

Ce schéma décrit un ordre ciblé et ne prétend pas être le catalogue du serveur en cours de construction. Les formats cryptographiques annoncés sont compatibles, mais les champs, l'enrôlement, les endpoints, la révocation, les états et l'idempotence doivent être négociés et testés ensemble. Une signature correcte n'établit pas à elle seule l'autorisation de déployer.

## Reste à réaliser avant activation

- Service SCM indépendant, configuration et enrôlement protégés, sélection de certificat et clés de confiance, rotation et révocation des clés.
- Journal anti-rejeu durable protégé, initialisation sûre, sérialisation des opérations et gestion des restaurations ; la séquence fournie au validateur est actuellement un paramètre, pas une persistance. Protection anti-rollback de version et horloge fiable.
- Téléchargement résilient en stockage protégé, protection contre remplacement entre vérification et utilisation, validation Authenticode et politique de signature des MSI.
- Politique de session VPN, installation MSI contrôlée et non concurrente, reprise après interruption, contrôles de santé, résultat persistant et remontée authentifiée avec rejeu idempotent ; rollback démontré.
- Interopérabilité serveur, tests mTLS réels, qualification Windows et intégration à l'installateur. Aucun de ces points n'est acquis par les tests de cette bibliothèque.

Exécuter les tests locaux : `dotnet run --project windows/client/Kermaria.Update.Tests/Kermaria.Update.Tests.csproj -c Release`.
