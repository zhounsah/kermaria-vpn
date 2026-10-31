# HA Windows Server 2025 et migration SoftEther

## Contexte / contraintes
- Deux VM distinctes : SRV-24 (Hyper-V SRV-01), SRV-25 (Hyper-V SRV-02), Windows Server 2025.
- SoftEther doit fonctionner **sans interruption** pendant l'installation/développement de Kermaria VPN.
- Une seule adresse IPv4 publique peut exister côté WAN ; nombre réel d'IP publiques et règles NAT **inconnu**, à auditer.
- Ports IKEv2/IPsec habituels UDP 500/4500 ; un même couple IP:protocole:port ne peut pas être publié vers deux services simultanément via simple port-forward.

## Modes HA
- Active/active possible **entre hubs différents**, pas deux bridges actifs vers le même segment sans mécanisme spécifique prouvé.
- Pour chaque hub bridgé : active/passive, propriétaire élu, durée de bail/epoch et fencing.
- Le client découvre une liste d'endpoints signée et se reconnecte à l'autre nœud sur défaut réel ; IP différente acceptable ; resynchronisation DNS/routes/ARP et reprise sessions applicatives par leurs propres mécanismes.
- En cas de partition ou d'absence de quorum, fermer le bridge potentiellement conflictuel et privilégier l'intégrité du LAN plutôt que la disponibilité au prix d'une boucle.
- Proposer un témoin indépendant ou un mécanisme d'arbitrage documenté ; ne pas simuler un quorum stable avec deux seuls nœuds sans témoin/fencing.

## Gestion d'IP et routage
- Les pools peuvent différer SRV-24/25 ; changement IP accepté. Si bridgé à un VLAN, les baux DHCP et l'appartenance au même sous-réseau doivent être cohérents, pas de double DHCP.
- Endpoint de découverte du cluster : mécanisme résistant au DNS périmé ; ne pas dépendre d'un seul nœud pour trouver l'autre.

## Cohabitation SoftEther
- Inventorier **en lecture seule** ports TCP/UDP, réseaux, bridges, services, interfaces, certificats, utilisateurs, IP, NAT, vSwitch, ACL.
- Réserver ports/IP distincts au prototype. Aucune prise de port existant, aucun arrêt SoftEther, aucune modification pare-feu production sans plan approuvé.
- Pour IKEv2 standard, concevoir un accès public séparé ou une **bascule ultérieure** des redirections UDP 500/4500 ; la redirection simultanée vers SoftEther et Kermaria n'est pas garantie.
- Prévoir export de la configuration Kermaria, rollback sans impact SoftEther, preuve de tests de bout en bout avant bascule.

## Tests HA nécessaires
1. Kill processus VPN nœud actif -> reconnexion via second nœud et accès L3/L2 restauré.
2. Arrêt VM active -> basculement fonctionnel.
3. Partition SRV-24/SRV-25 -> **aucun double bridge VLAN**.
4. Perte témoins/quorum -> comportement sûr explicite.
5. Redémarrage nœud initial -> pas de reprise brutale de propriété ni MAC flapping.
6. Perte API/Web -> clients connectés restent en ligne.
7. Collision port SoftEther simulée -> installer refuse proprement sans arrêt du service existant.
8. Dégradation d'UCG-Fiber/Freebox/WAN -> limites de la HA déclarées.

## Rollback
Documenter l'inventaire initial, sauvegarde de configuration non sensible ou chiffrée, retour des routes/NAT/ports exactement à l'état précédent et health-check SoftEther. Critère de non-régression prioritaire.
