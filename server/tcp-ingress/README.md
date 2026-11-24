# TCP ingress

Bibliothèque passive .NET 10 : aucun écouteur ni service ne démarre à la construction. L'appelant fournit les adresses IP et ports, au moins deux backends distincts, les limites et un instantané de readiness applicative par connexion. `RunAsync` ouvre l'écouteur, transmet l'adresse effectivement liée au callback, puis s'arrête avec son jeton d'annulation. Aucun composant ne fournit de sonde, de service Windows, de terminaison TLS ou de PROXY protocol.

L'instantané est lu une fois après acceptation. Le frontal essaie le backend préféré en premier, puis les autres dans l'ordre configuré. Il vérifie la fraîcheur de l'observation avant chaque tentative et avant de relayer les premiers octets. Les identifiants inconnus sont ignorés et un instantané avec une préférence inconnue ou des observations dupliquées est rejeté. L'appelant publie des instantanés cohérents et immuables. Le producteur et le frontal partagent une base temporelle fiable. Le frontal utilise le temps UTC de `TimeProvider`.

Un refus TCP, un délai de connexion dépassé ou un hôte ou réseau injoignable autorise l'essai du backend suivant. Dès qu'une connexion est établie, aucun repli ni déplacement de session ne se produit, même en cas d'erreur de transfert. Le frontal relaie le flux TLS chiffré octet pour octet. Le backend observe l'adresse source du frontal. Chaque sens propage le half-close après l'envoi des données et une erreur ou une annulation ferme les deux sens.

Le frontal borne les connexions simultanées, le backlog, les tampons et les délais de connexion. La limite globale de tampons est de 256 Mio. L'appelant peut choisir une durée maximale de session, tentatives de connexion comprises, ou `Timeout.InfiniteTimeSpan` pour laisser les sessions se terminer à leur rythme. À saturation, l'acceptation attend une place et les connexions supplémentaires dépendent du backlog système. La détection des boucles couvre les correspondances directes et les écouteurs génériques sur le même port. L'appelant doit vérifier les alias, NAT et routes indirectes. L'intégration doit fournir la journalisation des décisions et erreurs de session.

Exécution de l'essai autonome, sans dépendance externe :

```powershell
dotnet run --project server/tcp-ingress/TcpIngress.Tests/TcpIngress.Tests.csproj -c Release
```

L'essai utilise des sockets loopback et des ports éphémères, avec un délai global. Il vérifie les échanges TCP et une négociation TLS 1.3 mutuelle de bout en bout à l'aide de certificats de test. Les suites VPN couvrent séparément les CRL et l'admission. Les sondes de readiness, la VIP et le service Windows restent à intégrer et à qualifier.
