# L2, hubs, bridges et routeur IP

## Hub L2 par défaut
Un hub est un domaine de commutation isolé avec ports client, bridge, cascade et routeur. Apprentissage `(mac, vlan, port, last_seen)` avec vieillissement, FDB limitée ; unicast connu ciblé, inconnus/broadcast/multicast diffusés de façon contrôlée ; protection des déplacements MAC anormaux. Isolation inter-hub par défaut.

## Ethernet / VLAN
- Valider et parser Ethernet II, trames untagged et 802.1Q ; stratégie QinQ à décider explicitement ; pas d'accès à d'autres VLAN via tags forgés.
- Gestion `access` : un hub ↔ un VLAN ; `trunk` : seulement si configuré et autorisé, avec allowlist stricte de VLAN/PVID.
- Client distant = port avec VLAN virtuel affecté par politique **côté serveur** ; ignorer toute tentative de choix de hub/VLAN non autorisée.
- Ne pas créer de broadcast storm ; budget de broadcast/multicast, limites de trames/s, découverte de boucle et désactivation sûre du bridge affecté.
- Anti-DHCP rogue, RA Guard / filtrage IPv6 selon politiques ; ne pas supposer que désactiver IPv6 suffit.

## Bridge local vers VLAN physique
Fonctionnalité explicitement demandée, reproduisant le Local Bridge de SoftEther. Le bridge lie `hub_id` et **interface Windows identifiée par GUID** sur SRV-24/25 (vNIC/tag VLAN) ; mode access par défaut, trunk seulement en mode avancé.

Procédure de création (future, sur changement autorisé) : prévisualisation et validation de la topologie, présence du VLAN au vSwitch, contrôle de l'unicité du propriétaire HA, vérification MAC spoofing/port security, snapshot config, activation supervisée, test DHCP/ARP/ping et rollback automatique si échec. **Ne jamais effectuer ces opérations lors de la première passe Codex**.

Référence réelle : CultureVap VLAN 62, SRV-24 `10.35.62.253` (à vérifier), client VPN `10.35.62.1` ; UCG-Fiber route depuis VLAN 90 vers VLAN 62. Le bridge n'apparaît pas comme saut L3, ce qui est normal.

## L3 natif
Mettre en place un routeur IP avec interfaces virtuelles associées aux hubs, tables/routes et ACL. Les clients IKEv2 se connectent à des interfaces IP L3 : accès possible aux ressources d'un hub bridgé, mais pas transport direct de trames Ethernet IKEv2.

Il faut documenter le risque de conflit de subnet quand on utilise des pools routés qui recoupent une plage de VLAN physique. Pour l'accès bidirectionnel, définir routes de retour et adaptation au changement IP lors d'un failover.

## HA des ponts : règle non négociable
Pour un `hub_id + VLAN ID + domaine Ethernet physique` : **un seul nœud propriétaire actif** au même instant en mode active/passive. Epoch/fencing token lié à un arbitre et coupure immédiate si la validité d'autorité expire. Ne pas activer les deux bridges en même temps sous prétexte que deux serveurs répondent.

Tests requis : boucle Ethernet simulée, flapping MAC, broadcast limité, DHCP concurrent, VLAN injection, ARP spoof, perte réseau entre nœuds, reprise et vidage FDB.
