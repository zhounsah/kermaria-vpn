# TCP ingress

Bibliothèque passive .NET 10. L'appelant fournit les adresses IP et ports, les backends distincts, les limites et un instantané de readiness applicative par connexion. `RunAsync` ouvre l'écouteur, transmet l'adresse effectivement liée au callback, puis s'arrête avec son jeton d'annulation. L'hôte Windows fournit un mode SCM explicite `KermariaVpnTcpIngress`, dans un processus séparé du moteur.

Le frontal essaie le backend préféré en premier, puis les autres dans l'ordre configuré. Il consulte de nouveau l'instantané avant chaque tentative et avant de relayer les premiers octets. La limite de fraîcheur et l'expiration de la politique bornent la validité des preuves. Les identifiants inconnus sont ignorés et un instantané avec une préférence inconnue ou des observations dupliquées est rejeté lors du choix. Le producteur et le frontal partagent une base temporelle fiable. Le frontal utilise le temps UTC de `TimeProvider`.

Un refus TCP, un délai de connexion dépassé ou un hôte ou réseau injoignable autorise l'essai du backend suivant. Dès qu'une connexion est établie, aucun repli ni déplacement de session ne se produit, même en cas d'erreur de transfert. Le frontal relaie le flux TLS chiffré octet pour octet. Le backend observe l'adresse source du frontal. Chaque sens propage le half-close après l'envoi des données et une erreur ou une annulation ferme les deux sens.

Le frontal borne les connexions simultanées, le backlog, les tampons et les délais de connexion. La limite globale de tampons est de 256 Mio. L'appelant peut choisir une durée maximale de session, tentatives de connexion comprises, ou `Timeout.InfiniteTimeSpan` pour laisser les sessions se terminer à leur rythme. À saturation, l'acceptation attend une place et les connexions supplémentaires dépendent du backlog système. La détection des boucles couvre les correspondances directes et les écouteurs génériques sur le même port. L'appelant doit vérifier les alias, NAT et routes indirectes. L'intégration doit fournir la journalisation des décisions et erreurs de session.

## PROXY protocol v2

Un écouteur direct utilise les adresses de sa socket. Pour un écouteur interne dédié, l'option `ProxyProtocolV2` exige un en-tête PROXY v2 et des adresses IP de pairs TCP explicitement autorisées. Une connexion venant d'un autre pair est fermée avant la lecture de l'en-tête. Les en-têtes TCP IPv4 et IPv6 composés du bloc d'adresses sont pris en charge. Les TLV, la commande LOCAL et PROXY v1 sont rejetés. Le délai de lecture est configuré et borné.

Un backend reçoit un en-tête réencodé uniquement si `SendProxyProtocolV2` est activé pour ce backend. Les adresses proviennent alors de la socket directe ou de l'en-tête du pair autorisé. Le moteur commercial accepte ce mode via `proxy_protocol_v2: true` sur une adresse d'écoute explicite, avec `allowed_peers` contenant les adresses des frontaux. Il lit exactement un en-tête avant TLS et vérifie l'identité TLS et la politique d'admission ensuite. Les contrôles de réseau protègent le chemin entre pairs. La configuration des services et la recette dans la topologie de déploiement restent à effectuer.

Référence. [Spécification HAProxy](https://github.com/haproxy/haproxy/blob/master/doc/proxy-protocol.txt)

## Observation locale d'admission

La configuration explicite du moteur commercial peut fournir `ingress_probe_key_file`. Le fichier protégé contient une clé aléatoire dédiée, encodée en 32 à 256 octets ASCII alphanumériques. La clé et les jetons d'administration doivent être distincts. La source locale consulte la boucle locale IPv4 sur le port d'état défini pour chaque moteur.

Une preuve HMAC-SHA256 de requête lie le nonce aléatoire et l'organisation. Le moteur signe la réponse avec un domaine distinct, le même nonce et les octets exacts du JSON. L'éligibilité requiert une écoute commerciale liée à l'adresse du backend, une boucle d'admission active, un contrôle sain et la politique attendue par révision et SHA-256, dans sa période de validité. Une réponse absente, non authentifiée, périmée ou incohérente retire le backend de la sélection des nouvelles connexions. Les tests applicatifs G1 à G4 et le rôle exclusif de la VIP ont leur propre recette.

L'hôte utilise `--check-ingress-config --config PATH` pour valider le JSON et les ACL. Le processus séparé s'exécute sous SCM et LocalSystem avec `--ingress-service --config PATH`. Le schéma `kermaria-tcp-ingress-host-v1` demande une adresse d'écoute, les backends, la préférence et les délais explicites. Pour chaque backend, `statusPort`, `organization`, `policyRevision`, `policySha256` et `tokenPath` identifient l'observation attendue et le fichier de clé dédié partagé avec ce moteur. `sessionTimeoutMs: null` laisse se terminer les sessions à leur rythme. Le chargement et les accès au fichier de clé vérifient les protections de stockage Windows.

## Observation inter-nœuds

Une configuration de frontal peut associer des backends locaux et distants. Une source distante utilise l'objet `remote` avec `endpointAddress`, `endpointPort`, `serverName`, `serverSha256`, `clientCertificateSha256`, `clusterId`, `nodeId` et `generation`. Les champs `statusPort` et `tokenPath` de ce backend sont omis ou à `null`. L'adresse, le port de données, l'organisation, la révision et le digest attendus restent requis.

Le service opt-in `KermariaVpnIngressObservation` s'exécute dans un processus SCM distinct sous LocalSystem. Le mode `--check-observation-config --config PATH` vérifie le schéma et les accès aux fichiers. Le mode `--observation-service --config PATH` démarre l'écoute dédiée. Le schéma `kermaria-ingress-observation-host-v1` définit `listenAddress`, `listenPort`, `serverCertificateSha256`, `allowedClientSha256`, `maxConcurrentClients`, `timeoutMs`, `clusterId`, `nodeId`, `generation`, `readinessMaxAgeMs` et `backend`. Ce dernier décrit le moteur local et sa source HMAC. Les deux services sélectionnent leurs certificats locaux par empreinte dans `LocalMachine/My`.

Le canal accepte TLS 1.3 avec l'ALPN `kermaria-ingress-observation/1`. Chaque côté contrôle la chaîne, la révocation en ligne, l'usage du certificat et l'empreinte du pair. Le consommateur vérifie aussi le nom DNS. Après authentification, la requête `KVP-OBS1` demande une observation de lecture seule. Le serveur renvoie quatre octets de longueur en ordre réseau, puis jusqu'à 4 096 octets d'évidence JSON. Une longueur nulle indique que l'observation est indisponible.

Le service publie l'état observé sur son moteur local et conserve son horodatage d'origine. Le frontal exige la concordance du cluster, du nœud, de la génération configurée et de l'état de la politique. La comparaison de génération agit sur l'éligibilité du backend. Le transfert d'autorité de cluster et le fencing relèvent du journal et des rôles HA.

Le transport mTLS sert aussi de base au canal séparé de preuve d'exclusion des rôles. Le contrat de cession durable et sa recette locale sont décrits dans la [documentation d'autorité HA](../../docs/HA_AUTORITE_V1.md).

## Enregistrement Windows et maintenance

La console serveur expose les opérations sous `/api/v1/engine-setup/ingress/{role}`, avec `relay` pour le frontal et `observation` pour le service d'observation. Ces routes exigent l'authentification administrative de la console et les contrôles d'origine applicables aux mutations.

| Requête | Entrée et effet |
| --- | --- |
| `GET` | Observe l'identité SCM et le digest de la copie de configuration détenue par la console. |
| `POST prepare` | Prend `configPath` et `reason`. Vérifie la publication signée et fait contrôler les octets de la configuration par le host. Retourne `configSha256` et `manifestSha256`. |
| `POST register` | Reprend ces deux digests, `configPath` et `reason`. Vérifie l'ensemble des fichiers du host déclaré au manifeste, conserve une copie protégée du JSON, puis enregistre le service en démarrage manuel. |
| `POST start` et `POST stop` | Prennent `reason`. Le démarrage exige le manifeste approuvé, la configuration attendue et l'identité SCM exacte. Le résultat indique l'état SCM. |
| `POST remove` | Prend `reason`. Retire un service détenu, arrêté, et sa copie de configuration. Le fichier source fourni à la revue reste chez l'administrateur. |

Le processus SCM vérifie `--config-sha256` sur les octets qu'il désérialise au démarrage. Le dossier d'opérations conserve une intention protégée par rôle en cas d'interruption. Répéter `register` avec les mêmes digests permet de reprendre un enregistrement préparé. Après remplacement explicite d'une publication, une nouvelle revue et un nouvel appel `register` avec la même configuration permettent de rattacher le service arrêté au nouveau manifeste, en conservant sa commande SCM.

Pour une installation vierge, le MSI ne crée ni le frontal ni le service d'observation. Les deux services utilisant cette installation doivent être arrêtés pour une réparation ou une mise à niveau. Une désinstallation complète exige leur retrait explicite au préalable. Le MSI sépare cette opération de la suppression interne de mise à niveau majeure.

## Recette locale

Exécution de l'essai autonome.

```powershell
dotnet run --project server/tcp-ingress/TcpIngress.Tests/TcpIngress.Tests.csproj -c Release
```

L'essai utilise des sockets loopback et des ports éphémères, avec un délai global. Il vérifie les échanges TCP, le transfert des métadonnées PROXY v2 et le canal d'observation mTLS, y compris le refus d'un client révoqué avec une CRL signée de test servie en HTTP. Pour vérifier l'interopérabilité locale avec le moteur Rust, compiler `TcpIngress.Tests` et renseigner le chemin absolu de la DLL de test dans `KVP_INGRESS_DOTNET_TEST_DLL` avant d'exécuter `cargo test -p kvp-server --lib commercial_listener_status_tracks_real_bound_socket_and_shutdown -- --nocapture`. Les suites du host et de la console couvrent les refus de format, de digest et d'accès. Le cycle réel d'enregistrement/démarrage SCM avec une publication signée, la maintenance MSI native et la qualification sur deux nœuds restent ouverts.
