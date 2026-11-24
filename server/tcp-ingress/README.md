# TCP ingress

Bibliothèque passive .NET 10. L'appelant fournit les adresses IP et ports, au moins deux backends distincts, les limites et un instantané de readiness applicative par connexion. `RunAsync` ouvre l'écouteur, transmet l'adresse effectivement liée au callback, puis s'arrête avec son jeton d'annulation. Les sondes et le service Windows restent à intégrer.

L'instantané est lu une fois après acceptation. Le frontal essaie le backend préféré en premier, puis les autres dans l'ordre configuré. Il vérifie la fraîcheur de l'observation avant chaque tentative et avant de relayer les premiers octets. Les identifiants inconnus sont ignorés et un instantané avec une préférence inconnue ou des observations dupliquées est rejeté. L'appelant publie des instantanés cohérents et immuables. Le producteur et le frontal partagent une base temporelle fiable. Le frontal utilise le temps UTC de `TimeProvider`.

Un refus TCP, un délai de connexion dépassé ou un hôte ou réseau injoignable autorise l'essai du backend suivant. Dès qu'une connexion est établie, aucun repli ni déplacement de session ne se produit, même en cas d'erreur de transfert. Le frontal relaie le flux TLS chiffré octet pour octet. Le backend observe l'adresse source du frontal. Chaque sens propage le half-close après l'envoi des données et une erreur ou une annulation ferme les deux sens.

Le frontal borne les connexions simultanées, le backlog, les tampons et les délais de connexion. La limite globale de tampons est de 256 Mio. L'appelant peut choisir une durée maximale de session, tentatives de connexion comprises, ou `Timeout.InfiniteTimeSpan` pour laisser les sessions se terminer à leur rythme. À saturation, l'acceptation attend une place et les connexions supplémentaires dépendent du backlog système. La détection des boucles couvre les correspondances directes et les écouteurs génériques sur le même port. L'appelant doit vérifier les alias, NAT et routes indirectes. L'intégration doit fournir la journalisation des décisions et erreurs de session.

## PROXY protocol v2

Un écouteur direct utilise les adresses de sa socket. Pour un écouteur interne dédié, l'option `ProxyProtocolV2` exige un en-tête PROXY v2 et des adresses IP de pairs TCP explicitement autorisées. Une connexion venant d'un autre pair est fermée avant la lecture de l'en-tête. Les en-têtes TCP IPv4 et IPv6 composés du bloc d'adresses sont pris en charge. Les TLV, la commande LOCAL et PROXY v1 sont rejetés. Le délai de lecture est configuré et borné.

Un backend reçoit un en-tête réencodé uniquement si `SendProxyProtocolV2` est activé pour ce backend. Les adresses proviennent alors de la socket directe ou de l'en-tête du pair autorisé. Le moteur commercial accepte ce mode via `proxy_protocol_v2: true` sur une adresse d'écoute explicite, avec `allowed_peers` contenant les adresses des frontaux. Il lit exactement un en-tête avant TLS et vérifie l'identité TLS et la politique d'admission ensuite. Les contrôles de réseau protègent le chemin entre pairs. La configuration des services et la recette dans la topologie de déploiement restent à effectuer.

Référence. [Spécification HAProxy](https://github.com/haproxy/haproxy/blob/master/doc/proxy-protocol.txt)

Exécution de l'essai autonome, sans dépendance externe :

```powershell
dotnet run --project server/tcp-ingress/TcpIngress.Tests/TcpIngress.Tests.csproj -c Release
```

L'essai utilise des sockets loopback et des ports éphémères, avec un délai global. Il vérifie les échanges TCP, le transfert des métadonnées PROXY v2 sur une entrée dédiée et une négociation TLS 1.3 mutuelle de bout en bout à l'aide de certificats de test. Les suites VPN couvrent séparément les CRL et l'admission. Les sondes de readiness, la VIP et le service Windows restent à intégrer et à qualifier.
