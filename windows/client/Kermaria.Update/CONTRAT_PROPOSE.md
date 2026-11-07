# Mise à jour cliente : fondations et contrat proposé

État : bibliothèque expérimentale et processus SCM indépendant compilable. Le service reste inactif, n'appelle pas encore la bibliothèque et n'installe rien. Aucun endpoint n'est activé. Les tests sont locaux ; aucune communication avec un serveur ni installation Windows n'est démontrée. La mise à jour reste indisponible.

## Échange proposé

Le transport est HTTPS sortant, avec validation TLS et certificat client à clé privée fournis par l'appelant. Les redirections sont interdites par le client créé ici et les réponses sont limitées à 64 Kio. L'URL de consultation est configurée explicitement : aucun chemin serveur n'est supposé. La fonction de lecture accepte un `HttpClient` fourni par l'appelant ; celui-ci doit utiliser ces mêmes exigences, notamment l'absence de redirection.

Une enveloppe JSON contient exactement `payload` et `signature`, tous deux encodés en Base64. `payload` désigne les octets JSON UTF-8 exacts signés avec ECDSA P-256 et SHA-256. La signature est au format IEEE P1363, soit 64 octets `r || s`, pas DER. La clé publique de confiance est fournie localement, jamais par l'enveloppe. Les champs inconnus, absents et dupliqués sont refusés.

Le payload proposé est un ordre unique destiné à un client :

```json
{"schema":"kermaria-update-deployment-v1","clientId":"client-1","deploymentId":"0f38faab-02ad-4c82-bcb5-97a57dbec10a","sequence":7,"version":"1.2.3","notBefore":"2026-11-07T10:00:00Z","expiresAt":"2026-11-07T11:00:00Z","revoked":false,"package":{"url":"https://updates.example/package.msi","size":123,"sha256":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","signature":"BASE64_P1363"}}
```

`sequence` doit dépasser la dernière séquence acceptée du client ; la même séquence est acceptée uniquement pour reprendre les octets exacts du même ordre déjà réservé. `clientId` doit correspondre exactement ; la fenêtre utilise l'horloge locale et `revoked` doit être faux. L'URL du paquet doit rester sur la même origine HTTPS que celle configurée. La signature de paquet est une signature ECDSA P-256 P1363 sur le condensat SHA-256 brut des octets du paquet ; sa clé de confiance est fournie localement. La taille et le condensat du flux sont vérifiés avant tout usage éventuel.

La version produit est strictement `MAJOR.MINOR.PATCH` ou `MAJOR.MINOR.PATCH-rc.N`. Chaque composant est un entier décimal non négatif sans zéro initial, borné à `Int32.MaxValue` ; `N` est strictement positif. À composants égaux, `rc.1 < rc.2 < version finale`. Une version à quatre composants, un autre suffixe ou une métadonnée de build sont refusés. Le numéro `ProductVersion` MSI est distinct : aucune correspondance n'est déduite automatiquement. La comparaison est disponible, mais la version effectivement installée n'est pas encore connue de façon fiable et l'anti-rollback des versions n'est pas activé.

Ce schéma décrit un ordre ciblé et ne prétend pas être le catalogue du serveur en cours de construction. Un adaptateur serveur produit ce format et un test local utilise les deux bibliothèques. L'enrôlement, les endpoints, la révocation durable, les états et l'idempotence restent à réaliser. Une signature correcte n'établit pas à elle seule l'autorisation de déployer.

## Stockage et orchestration

`ReplayJournal.Provision` initialise explicitement une fois un journal lié à l'identité client, à l'origine et à la clé publique de métadonnées ; l'ouverture normale refuse un journal absent ou corrompu. Un verrou exclusif couvre sa durée de vie. Le remplacement est écrit et synchronisé avant publication ; un ordre est réservé avant le téléchargement et seul son enveloppe exacte peut reprendre après un échec. Le journal repose sur un répertoire Windows local préexistant dont les propriétaires, ACL et ancêtres sont vérifiés. La restauration ou suppression par un administrateur privilégié, la restauration d'un disque ou d'un snapshot et l'initialisation mal conduite ne sont pas protégées par un ancrage externe. L'initialisation ne doit pas être répétée pour contourner une perte de journal.

`UpdateCoordinator` consulte l'URL configurée avec le client mTLS, vérifie l'ordre puis réserve sa séquence. Il télécharge dans un fichier inédit du répertoire contrôlé, borne la taille et le temps, vérifie la signature et le condensat, demande à Windows `WinVerifyTrust` de vérifier Authenticode et recontrôle la fenêtre de validité. Le fichier est maintenu ouvert contre l'écriture et la suppression, puis supprimé à la fin de l'inspection. Après coupure, la reprise retélécharge entièrement ; les fragments ne sont pas conservés. Un arrêt brutal peut laisser un fichier temporaire ; aucun nettoyage automatique n'est implémenté. Le résultat `PreparedUpdate` n'expose pas de commande d'installation.

Les contrôles ACL réels, le succès Authenticode avec un MSI signé et les comportements réseau réels restent à qualifier. L'appel WinVerifyTrust n'établit pas encore une politique d'éditeur explicitement autorisé, ni une garantie démontrée de révocation disponible. Aucun installateur ne peut être appelé par cette tranche.

## Service et reste à réaliser avant activation

Projet `../Kermaria.Update.Service/Kermaria.Update.Service.csproj`, exécutable `Kermaria.Update.Service.exe --service`, nom SCM `KermariaVpnUpdate`, cible `net10.0-windows`. Publier l'ensemble du répertoire avec .NET 10 Windows disponible ou en autonome ; le service journalise `unavailable_not_configured` et attend l'arrêt. Il n'est ni enregistré ni validé sous SCM. Le nom et le comportement sont une proposition d'intégration pour l'installateur, pas une validation de celui-ci.

- Raccordement du processus SCM, configuration et enrôlement protégés, sélection de certificat et clés de confiance, rotation et révocation des clés.
- Qualification du journal et de son initialisation, gestion des restaurations, ancrage contre retour arrière privilégié, anti-rollback des versions et horloge fiable.
- Qualification du stockage et du téléchargement, gestion des fichiers résiduels et politique de signature et d'éditeur MSI, avec révocation vérifiée.
- Politique de session VPN, installation MSI contrôlée et non concurrente, reprise après interruption, contrôles de santé, résultat persistant et remontée authentifiée avec rejeu idempotent ; rollback démontré.
- Interopérabilité serveur, tests mTLS réels, qualification Windows et intégration à l'installateur. Aucun de ces points n'est acquis par les tests de cette bibliothèque.

Exécuter les tests locaux : `dotnet run --project windows/client/Kermaria.Update.Tests/Kermaria.Update.Tests.csproj -c Release`.
