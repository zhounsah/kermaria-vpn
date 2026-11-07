# Mise à jour cliente : fondations et contrat proposé

> Actualisation : le service possède maintenant un raccordement expérimental LAB_ONLY décrit dans [PIPELINE_AUTOMATIQUE_LAB.md](PIPELINE_AUTOMATIQUE_LAB.md). Le contrat d'ordre signé est passé à `kermaria-update-deployment-v2` dans la source, avec une séquence de tentative distincte de celle du paquet. Le dernier MSI signé installé sur la clone contient encore le protocole précédent. Les passages historiques ci-dessous décrivent le socle initial ; l'état et les limites du nouveau pipeline figurent dans ce document.

État : bibliothèque expérimentale et processus SCM indépendant compilable. Le service peut consulter un endpoint explicitement configuré après provisionnement, mais n'installe rien. Aucun serveur existant n'est supposé. Les tests sont locaux ; aucune communication avec un serveur ni installation Windows n'est démontrée. L'installation automatique reste indisponible.

## Échange proposé

Le transport est HTTPS sortant, avec validation TLS et certificat client à clé privée fournis par l'appelant. Les redirections sont interdites par le client créé ici et les réponses sont limitées à 64 Kio. L'URL de consultation est configurée explicitement : aucun chemin serveur n'est supposé. La fonction de lecture accepte un `HttpClient` fourni par l'appelant ; celui-ci doit utiliser ces mêmes exigences, notamment l'absence de redirection.

Une enveloppe JSON contient exactement `payload` et `signature`, tous deux encodés en Base64. `payload` désigne les octets JSON UTF-8 exacts signés avec ECDSA P-256 et SHA-256. La signature est au format IEEE P1363, soit 64 octets `r || s`, pas DER. La clé publique de confiance est fournie localement, jamais par l'enveloppe. Les champs inconnus, absents et dupliqués sont refusés.

Le payload proposé est un ordre unique destiné à un client :

```json
{"schema":"kermaria-update-deployment-v2","clientId":"client-1","deploymentId":"0f38faab-02ad-4c82-bcb5-97a57dbec10a","sequence":8,"packageSequence":7,"version":"1.2.3","notBefore":"2026-11-07T10:00:00Z","expiresAt":"2026-11-07T11:00:00Z","revoked":false,"package":{"url":"https://updates.example/package.msi","size":123,"sha256":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","signature":"BASE64_P1363"}}
```

`sequence` doit dépasser la dernière séquence de tentative acceptée du client ; la même séquence est acceptée uniquement pour reprendre les octets exacts du même ordre déjà réservé. `packageSequence` doit être positive, ne pas dépasser `sequence` et correspondre à la séquence du paquet dans le catalogue signé. `clientId` doit correspondre exactement ; la fenêtre utilise l'horloge locale et `revoked` doit être faux. L'URL du paquet doit rester sur la même origine HTTPS que celle configurée. La signature de paquet est une signature ECDSA P-256 P1363 sur le condensat SHA-256 brut des octets du paquet ; sa clé de confiance est fournie localement. La taille et le condensat du flux sont vérifiés avant tout usage éventuel.

La version produit est strictement `MAJOR.MINOR.PATCH` ou `MAJOR.MINOR.PATCH-rc.N`. Chaque composant est un entier décimal non négatif sans zéro initial, borné à `Int32.MaxValue` ; `N` est strictement positif. À composants égaux, `rc.1 < rc.2 < version finale`. Une version à quatre composants, un autre suffixe ou une métadonnée de build sont refusés. Le numéro `ProductVersion` MSI est distinct : aucune correspondance n'est déduite automatiquement. La comparaison est disponible, mais la version effectivement installée n'est pas encore connue de façon fiable et l'anti-rollback des versions n'est pas activé.

Ce schéma décrit un ordre ciblé et ne prétend pas être le catalogue du serveur en cours de construction. Un adaptateur serveur produit ce format et un test local utilise les deux bibliothèques. L'enrôlement, les endpoints, la révocation durable, les états et l'idempotence restent à réaliser. Une signature correcte n'établit pas à elle seule l'autorisation de déployer.

## Stockage et orchestration

`ReplayJournal.Provision` initialise explicitement une fois un journal lié à l'identité client, à l'origine et à la clé publique de métadonnées ; l'ouverture normale refuse un journal absent ou corrompu. Un verrou exclusif couvre sa durée de vie. Le remplacement est écrit et synchronisé avant publication ; un ordre est réservé avant le téléchargement et seul son enveloppe exacte peut reprendre après un échec. Le journal repose sur un répertoire Windows local préexistant dont les propriétaires, ACL et ancêtres sont vérifiés. La restauration ou suppression par un administrateur privilégié, la restauration d'un disque ou d'un snapshot et l'initialisation mal conduite ne sont pas protégées par un ancrage externe. L'initialisation ne doit pas être répétée pour contourner une perte de journal.

`UpdateCoordinator` consulte l'URL configurée avec le client mTLS, vérifie l'ordre puis réserve sa séquence. Il télécharge dans un fichier inédit du répertoire contrôlé, borne la taille et le temps, vérifie la signature et le condensat, demande à Windows `WinVerifyTrust` de vérifier la signature Authenticode primaire, compare le SHA-256 du certificat du signataire effectivement remonté par WinTrust au pin configuré et recontrôle la fenêtre de validité. Le fichier est maintenu ouvert contre l'écriture et la suppression, puis supprimé à la fin de l'inspection. Après coupure, la reprise retélécharge entièrement ; les fragments ne sont pas conservés. Un arrêt brutal peut laisser un fichier temporaire ; aucun nettoyage automatique n'est implémenté. Le résultat `PreparedUpdate` n'expose pas de commande d'installation.

Les contrôles ACL réels, le succès Authenticode avec un MSI signé et les comportements réseau réels restent à qualifier. Le pin est obligatoire ; l'absence ou le désaccord du signataire est refusé. Le chemin natif d'extraction du signataire et le succès d'un MSI réellement signé doivent encore être qualifiés. La disponibilité et l'application effective de la révocation restent à démontrer. Aucun installateur ne peut être appelé par cette tranche.

## Chaîne de signature LAB_ONLY et condition de livraison

La signature de code doit utiliser une autorité de laboratoire distincte de la CA VPN. Son certificat de signature de code, sa chaîne de confiance et son empreinte SHA-256 ne sont pas fournis par ce dépôt. Ils doivent être provisionnés uniquement sur les VM DEV autorisées, avec une clé privée conservée hors Git et hors des journaux. Le pin `codeSignerCertificateSha256` correspond au certificat signataire final, pas à la CA ni au certificat mTLS. Le pin est explicite et obligatoire ; aucune valeur par défaut de confiance n'est embarquée.

Le client vérifie actuellement le SHA-256 porté par l'ordre signé et la signature détachée du paquet. Le serveur peut construire cet ordre à partir d'un catalogue signé vérifié localement, mais aucun protocole réseau ne fournit encore au client le catalogue signé et son association à l'ordre. **La condition de livraison demandée — SHA-256 vérifié à partir du catalogue signé — n'est donc pas acquise.** Il faut ajouter la vérification du catalogue par le client et un test réel avec un MSI signé par la chaîne LAB_ONLY avant toute installation.

## Service et reste à réaliser avant activation

Projet `../Kermaria.Update.Service/Kermaria.Update.Service.csproj`, exécutable `Kermaria.Update.Service.exe --service`, nom SCM `KermariaVpnUpdate`, cible `net10.0-windows`. Publier l'ensemble du répertoire avec .NET 10 Windows disponible ou en autonome. Il n'est ni enregistré ni validé sous SCM. Le nom et le comportement sont une proposition d'intégration pour l'installateur, pas une validation de celui-ci.

### Configuration machine explicite

Le service lit uniquement `%ProgramData%\KermariaVPN\Update\update-config.json`. Le répertoire et le fichier doivent déjà exister sur un disque local et satisfaire les contrôles d'ACL et de propriétaires du code ; ils ne sont pas créés automatiquement. La configuration ne contient aucune clé privée. Exemple de structure, les valeurs entre chevrons sont à remplacer :

```json
{"schema":"kermaria-update-config-v1","clientId":"client-1","origin":"https://updates.example/","endpoint":"https://updates.example/poll","clientCertificateSha256":"<SHA256_CERTIFICAT_CLIENT_HEX>","codeSignerCertificateSha256":"<SHA256_CERTIFICAT_SIGNATURE_CODE_LAB_HEX>","metadataPublicKey":"<SPKI_P256_BASE64>","packagePublicKey":"<SPKI_P256_BASE64>","pollIntervalSeconds":300}
```

Les clés sont des SubjectPublicKeyInfo DER publics, encodés en Base64 canonique. L'empreinte SHA-256 désigne exactement un certificat avec clé privée dans `LocalMachine\My`, usage `clientAuth` explicite, chaîne de confiance Windows et contrôle de révocation en ligne. La clé privée doit être accessible au compte du service. L'endpoint doit être HTTPS et sur l'origine configurée, sans identifiant ni fragment ; l'intervalle va de 60 à 86400 secondes. Les champs inconnus, manquants et dupliqués sont refusés. Le client HTTPS n'accepte pas les redirections et conserve la validation TLS Windows.

Après avoir provisionné le répertoire et la configuration protégés, un administrateur peut initialiser le journal une seule fois avec `Kermaria.Update.Service.exe --initialize-journal`. Cette commande refuse un journal existant ; elle ne doit pas servir à contourner une perte ou une restauration. Le service normal n'initialise jamais le journal. Un changement de configuration exige un redémarrage ; un changement d'identité, d'origine ou de clé de métadonnées exige une procédure explicite de migration du journal, non fournie ici.

Après vérification de la configuration, du certificat et du journal, le service lance le polling en série. Il émet `configuration_or_identity_unavailable` si ses prérequis sont indisponibles, `poll_unavailable` en cas d'échec de consultation ou de vérification et `package_checked_not_installed` uniquement lorsque le paquet a passé les contrôles implémentés. Ces événements ne prouvent ni installation ni état VPN. En cas d'échec de démarrage des prérequis, une nouvelle tentative intervient après 60 secondes ; la consultation utilise l'intervalle configuré. Une même enveloppe déjà réservée peut entraîner un nouveau téléchargement à chaque consultation : aucun accusé ou état final serveur n'est encore implémenté.

La réponse d'ordre est HTTP `200` avec une enveloppe signée individuelle. Le client accepte désormais HTTP `204` du seul endpoint d'ordre comme absence explicite de mise à jour, après vérification du catalogue ; le service rapporte `no_update_available` et attend le prochain intervalle. Cette branche est testée localement, sans réponse `204` d'un serveur réel qualifiée.

- Qualification réelle du processus SCM, de la configuration et du certificat mTLS ; enrôlement, rotation et révocation des clés de signature.
- Qualification du journal et de son initialisation, gestion des restaurations, ancrage contre retour arrière privilégié, anti-rollback des versions et horloge fiable.
- Qualification du stockage et du téléchargement, gestion des fichiers résiduels et politique de signature et d'éditeur MSI, avec révocation vérifiée.
- Politique de session VPN, installation MSI contrôlée et non concurrente, reprise après interruption, contrôles de santé, résultat persistant et remontée authentifiée avec rejeu idempotent ; rollback démontré.
- Interopérabilité serveur, tests mTLS réels, qualification Windows et intégration à l'installateur. Aucun de ces points n'est acquis par les tests de cette bibliothèque.

Exécuter les tests locaux : `dotnet run --project windows/client/Kermaria.Update.Tests/Kermaria.Update.Tests.csproj -c Release`.
