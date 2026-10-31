# ADR-010 — HA et propriété exclusive d'un bridge physique

**Statut : proposition, non implémentée ni validée.** Un hub L2 et un routeur L3 sont distincts. Aucun bridge physique n'est activé au démarrage.

## Décision proposée

Deux nœuds et un témoin indépendant forment trois votants ; une majorité de deux est nécessaire pour décider. Le témoin conserve une voix et des métadonnées de consensus, sans acheminer le trafic. Chaque ressource physique (identité stable du segment et de l'interface) a un seul propriétaire désigné, un terme monotone et une révision de configuration. Le contrôle utilise un consensus éprouvé, une identité mutuelle et un stockage durable ; rien de cela n'est encore choisi ou implémenté. La perte de quorum interdit toute nouvelle acquisition. Un bail de temps seul n'est pas une preuve de désactivation : dérive d'horloge, gel du processus, partition et reprise depuis snapshot rendent cette garantie insuffisante.

Avant activation sur le remplaçant, un mécanisme indépendant **vérifié et adapté au laboratoire** doit isoler l'ancien propriétaire (par exemple alimentation/port physique contrôlé par un équipement indépendant) et confirmer effectivement son effet ; un simple ordre RPC, une perte de heartbeat ou l'arrêt supposé du processus ne suffisent pas. Si l'isolation ne peut pas être prouvée, rester fermé. Un jeton d'époque contrôlé au point d'accès serait une autre possibilité seulement si ce point rejette effectivement les anciennes époques. Les VM et commutateurs doivent être testés pour les pannes et reprises, y compris opérateur privilégié et restauration.

## Partition et reprise

Un nœud qui perd quorum cesse de transférer et désactive son bridge ; cependant sa défaillance peut empêcher cette action, d'où le fencing préalable. La partition minoritaire ne peut acquérir aucune ressource. Une reprise démarre fermée, recharge le terme depuis un stockage protégé et ne reprend pas automatiquement la propriété. Aucun scénario ne permet deux bridges actifs sur le même segment. Une panne commune du témoin ou du mécanisme de fencing réduit la disponibilité ; elle ne justifie pas d'ignorer le contrôle.

## Bascule et découverte

Une liste d'endpoints versionnée, signée et bornée doit inclure identité du cluster, expiration et protection anti-rejeu durable ; DNS seul n'établit pas l'identité. Le client valide le certificat et les droits avant toute reconnexion. Une nouvelle IP de serveur et, si la politique l'autorise, une nouvelle IP de client sont possibles : renouvellement DHCP ou configuration L3, routes et DNS doivent être réconciliés après admission ; les sessions applicatives peuvent casser. Les baux et pools ne doivent pas se chevaucher sans coordination. Aucune continuité transparente n'est revendiquée.

## Validation préalable

Tests isolés : arrêt brutal actif, partition asymétrique, témoin perdu, panne du fencing, rétablissement d'un ancien nœud, horloge décalée, stockage restauré, changement IP et absence de double bridge observée à l'extérieur des nœuds. Contrôler également l'indépendance réelle du témoin et du fencing. Tant que ces essais et le protocole de contrôle ne sont pas validés, aucune HA physique n'est autorisée.

