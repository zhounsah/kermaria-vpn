# Routeur IPv4 en mémoire — LAB_ONLY

Cette bibliothèque effectue une décision et une transformation IPv4 en mémoire. Elle ne crée aucune interface, route, carte ou bridge du système. Un routeur appartient à une organisation et contient des interfaces logiques associées chacune à un hub, des routes et des règles d'autorisation directionnelles. Les identifiants d'organisation et de hub fournis à `forward_ethernet` doivent provenir d'une session authentifiée et d'un port vérifié côté serveur : le routeur ne procède pas lui-même à l'authentification et ses opérations de configuration ne sont pas une API d'administration.

L'entrée accepte une trame Ethernet II non taguée destinée à la MAC de l'interface routeur. Le port access du hub doit retirer son tag avant la remise. Le routeur valide l'en-tête IPv4 et sa somme de contrôle, la longueur, le TTL, les adresses et la MTU, puis choisit la route au préfixe le plus long. Les routes directement connectées doivent viser le sous-réseau de sortie ; une passerelle doit être une adresse joignable dans ce sous-réseau. Une règle explicite permet le couple d'interfaces et les préfixes source/destination ; sans règle, le paquet est refusé. En cas d'acceptation, le TTL est décrémenté et la somme de contrôle recalculée.

La sortie `RoutedPacket` contient l'organisation, le hub et l'interface de sortie, le prochain saut et le paquet IP. L'appelant doit résoudre le prochain saut et autoriser sa MAC avant de construire la trame Ethernet avec `ethernet_frame`. L'ARP, la table de voisins, l'injection dans une interface réelle et la liaison continue avec l'orchestrateur ne sont pas implémentés. Les résultats des tests avec `Fabric` et `Hub` concernent des trames en mémoire : **ils ne prouvent pas un ping ni une résolution ARP réels**.

Les paquets IPv6 sont refusés explicitement pour éviter une interprétation erronée ; l'API de sortie et les interfaces sont séparées afin de permettre un futur traitement IPv6 distinct. Les options IPv4, fragments entrants, livraison locale, ICMP d'erreur et fragmentation de sortie sont également refusés ou absents. Si la MTU de sortie est trop petite, `MtuExceeded` est renvoyé à l'appelant ; aucun paquet ICMP « fragmentation needed » n'est actuellement émis. Les datagrammes multicast, adresses non unicast et destinations de sous-réseau/diffusion directement connectées ne sont pas routés. Ce code n'est pas un pare-feu complet : les ACL vérifient interfaces et préfixes, sans suivi d'état, inspection de ports ou protection contre toutes les usurpations.

Chaque décision produit un événement structuré en mémoire, sans contenu de paquet ni secret, et des compteurs saturants. Les 256 derniers événements sont conservés ; il n'y a ni audit persistant, ni horodatage, ni collecte externe. Les listes d'interfaces, de routes et de règles sont bornées. La création et la suppression dynamiques de routes et d'interfaces, la reprise, la concurrence et l'actualisation transactionnelle sont à intégrer au service serveur.

```powershell
cargo test -p kvp-router --locked
```

Les tests couvrent les préfixes, le checksum, le TTL, la MTU, les fragments, la sélection de route, le refus par défaut, les associations organisation/hub et le passage entre hubs en mémoire. Voir également les conditions de compilation générales dans `docs/BUILD_WINDOWS.md`.

## Intégration au serveur LAB_ONLY

Le serveur dispose désormais d’un module d’intégration optionnel : interfaces et voisins signés, ACL inter-hubs explicites, ARP sollicité et ICMP TTL/MTU. La bibliothèque demeure indépendante et ne crée pas de carte. Voir [ADR 008](../../docs/ADR-008-ROUTAGE-IPV4-LAB.md) pour les limites et les preuves.
