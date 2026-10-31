# Recette et campagnes de test

## Tests unitaires / CI
- Switch Ethernet : apprentissage MAC, unicasts, unknown unicast, broadcast, multicast, âge FDB, taille FDB, VLAN access/trunk, changement de port, isolation multi-hubs, MAC anti-spoofing.
- Protocole : parser strict, bornes, versions, refus d'identité/hub invalides, récupération d'erreurs sans crash, tests de propriété/fuzzing.
- Auth : certificats valides/invalides, rotation, droits du hub, règles denies, API RBAC, logs sans secrets.
- Routeur : routes retour L3, MTU, ICMP, absence de fuite multi-hub ; simulations IP.
- Windows adapter : création plusieurs instances, MAC stables et uniques, restart, retrait sans impact carte physique, pilote signé en environnement test.

## Tests d'intégration labo
1. Deux clients virtuels échangent ARP + ICMP en L2 sur **hub simulé sans VLAN réel**.
2. Deux hubs distincts restent isolés.
3. Client Kermaria -> serveur sur réseau distant : paquet Ethernet chiffré via transport QUIC et décapsulé ; aucune trame non authentifiée n'est injectée.
4. Réseau de labo Windows avec 2 cartes virtuelles physiques/logiques et bridge à VLAN de test ; diffusion/broadcast contrôlés.
5. Débit/latence et résilience : 1/10/100 sessions simulées, loss 0/1/5 %, reconnexion après coupure.
6. Tests de tunnel L3, DNS, split/full, règles pare-feu et accès bidirectionnel.
7. IKEv2 Windows natif : certificats, EAP si retenu, route, DNS, NAT-T, reconnexion ; **non couvert tant que module pas réalisé**.
8. HA : propriétaires de bridges cohérents, partition et fencing ; changements d'IP et routes après basculement.
9. Web et client local : mêmes permissions avec mêmes jeux de politiques ; actions refusées correctement.
10. Compatibilité cohabitation SoftEther en bac à sable : ports distincts, aucune modification services existants.

## Recette HOME.BZH — uniquement après décision de déploiement explicite
- Sur poste pilote CultureVap, connexion VPN125 avant jonction ; VPN126 certificat machine après ; ressources AD/DNS/RDS selon ACL.
- `RDC-07 (172.16.90.1)` peut joindre un client VPN CultureVap dans VLAN 62 avec routage via UCG-Fiber (cas connu SoftEther).
- SRV-24 inactif => SRV-25 ; IP client peut changer ; accès rétabli ; pas de double bridge.
- Perte Web manager n'entraîne pas déconnexion ; perte quorum évite collision L2 ; sauvegarde/restauration config validée.
- Signature pilote Windows OK, Secure Boot et HVCI non dégradés, logs sans secrets, audit externe conclu avant production.

## Conditions de livraison
Chaque lot produit : code, test reproductible, capture/trace de résultat, documentation, limitations connues, protocole de rollback s'il touche Windows. Un test sans exécution réelle doit être marqué `NON EXECUTE`.
