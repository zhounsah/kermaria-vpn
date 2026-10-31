# Spécifications fonctionnelles V1.2

**Portée produit mise à jour le 31 octobre 2026 :** Kermaria VPN vise une distribution internationale, auto-hébergée et multi-organisations. Les cas HOME.BZH de ce document sont des scénarios de validation et ne définissent aucune valeur de configuration active ni dépendance structurelle. Voir `docs/PRODUCT_STRATEGY.md` et `contracts/v2`.

## But principal
Permettre à un poste distant d'accéder aux ressources autorisées de HOME.BZH comme s'il disposait d'une connectivité locale, en distinguant explicitement L2 (Ethernet commuté), L3 (IP routé), sécurité, authentification et rôle utilisateur. Le slogan « chez soi sans être chez soi » **n'implique pas** d'exposer tous les VLAN sans contrôle.

## Besoins P0 (nécessaires au remplacement final de SoftEther)
- Connexion chiffrée authentifiée depuis l'extérieur, moteur Kermaria natif client/serveur.
- Hub Ethernet virtuel L2 avec tables MAC, diffusion locale contrôlée et ports isolés par environnement.
- Bridge d'un hub sur un VLAN physique autorisé, notamment le cas CultureVap / VLAN 62, comme SoftEther actuellement.
- L3 natif : routage inter-réseaux, split/full tunnel, DNS internes, IPv4 d'abord ; compatibilité IPv6 conçue dès le départ.
- Clients joignables dans les deux sens : LAN -> VPN et VPN -> LAN, sous réserve ACL et pare-feu Windows.
- Provisionnement de plusieurs cartes réseau virtuelles Windows : création, suppression, nommage, IP, MAC unique, MTU, persistance, associations au profil et supervision.
- Au moins un protocole d'accès distant **standard sans client propriétaire** ; priorité IKEv2/IPsec, validation interopérabilité Windows. Cette exigence n'autorise pas à revendiquer IKEv2 sans serveur réellement compatible.
- Windows Server 2025 x64 sur deux VM SRV-24/SRV-25, cohabitation avec SoftEther en production jusqu'à recette.
- HA : reconnexion automatique, changement d'IP client permis, ni conservation de session ni failover sans coupure promis.
- Web Admin par nœud et vue centralisée, agent local avec permissions reflétées de manière cohérente, RBAC et audit.

## Besoins P1
- Always On service Windows avant ouverture de session lorsque requis (VPN125/126 CultureVap) ; profil bootstrap sécurisé, certificat machine après jonction.
- Détection du LAN HOME.BZH via challenge authentifié, non via SSID seul ; aucune route Tailscale ou VPN superflue sur LAN vérifié.
- Tailscale secours : diagnostic et activation contrôlée si déjà installé et provisionné ; gestion des conflits de routes et DNS.
- Diagnostic centralisé (routes, DNS, interfaces, certificats, latence, débit, journaux) et commandes autorisées à distance avec RBAC.
- OpenVPN compatible TUN/TAP si justifié par besoin d'équipements tiers ; bridges L2 inter-sites/cascades.

## Besoins P2
- L2TP/IPsec pour héritage, clients mobiles propriétaires, QoS avancée, portail de supervision étendu, réparation réseau contrôlée.

## Contraintes validées
- Windows Server 2025 sur SRV-24/25 ; SoftEther fonctionne en parallèle pendant la migration.
- L2 par défaut et L3 natif, même si un client IKEv2 reste L3 et ne se transforme pas en interface Ethernet L2.
- Addressage HA : IP VPN différente après reconnexion acceptable.
- Web admin prioritaire, administration locale sans contournement de rôles ; mêmes opérations visibles dans les deux interfaces selon contexte.
- Les hubs peuvent être bridgés directement vers un VLAN physique avec configuration explicite, **pas** automatiquement à la création du hub.

## Non-objectifs pour la première implémentation
- Aucune assurance de production avant test, audit et signature des pilotes.
- Pas de conservation transparente de sessions TCP/SMB/RDP lors d'une panne.
- Pas d'implémentation simultanée de tous les standards VPN dès le premier lot.
- Pas de suppression de SoftEther avant validation formelle de l'ensemble des usages.

## Cas d'usage HOME.BZH
- Poste `RDC-07` observé dans le VLAN 90 avec `172.16.90.1/24` ; la passerelle `172.16.90.254` route vers un client VPN CultureVap `10.35.62.1` via le VLAN 62 ; serveur SoftEther SRV-24 connu dans ce VLAN `10.35.62.253` (adresse déclarée dans les échanges, à revalider en audit).
- `VPN125` CultureVap bootstrap pré-jonction et `VPN126` certificat machine après jonction. Ne pas supposer que les IP de production, numéros des profils ou identifiants sont disponibles au prototype.
- `SRV-24` sur hyperviseur SRV-01, `SRV-25` sur SRV-02. Topologie réelle du vSwitch et du MAC spoofing à auditer.

## Performance / SLO
Aucune promesse chiffrée sans mesures de référence. Instrumenter dès la V0 : p50/p95 latence, débit utile, CPU/Go, taux de pertes, délai de reconnexion, consommation mémoire, broadcasts/s, sessions/hub.
