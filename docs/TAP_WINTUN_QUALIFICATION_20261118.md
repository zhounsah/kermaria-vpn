# Kermaria VPN — qualification de TAP-Windows6 et Wintun

18 novembre 2026 (Europe/Paris)

## Résultat

**GO pour l’intégration du mode access TAP et les essais suivants en laboratoire. NO-GO pour la mise en production de ce lot.**

Le client Windows propose une interface TAP-Windows6 existante dans la découverte Ethernet. Le client ouvre cette interface exclusivement et vérifie son identité PnP, sa MAC et l’empreinte du pilote avant de relier le périphérique à la session TLS. Il monte le lien après l’admission correspondant à l’organisation, au hub, au port, au segment, à la MAC et à la révision. La surveillance de la politique, de la durée de vie de l’admission et de la révocation utilise le même chemin que pour l’adaptateur historique. Le CAB KVD2 0.8.1.2 reste archivé.

Le traitement L3 continue d’utiliser l’API IP de Wintun. Le MSI explique que l’administrateur installe séparément le pilote TAP signé pour le mode Ethernet. L’installation de Kermaria reste vierge. Les sources du moteur serveur et du pont Npcap, de l’administration, d’AD et de la HA sont hors de ce diff.

## Distributions vérifiées

| Composant | Provenance et contrôle |
|---|---|
| TAP-Windows6 9.27.0 | Fonctionnalité `Drivers.TAPWindows6` du MSI officiel OpenVPN Community 2.7.8-I002 x64. Authenticode du MSI valide, SHA-256 `33104DD02C48CBA172612882B1AF6276422B1B4340D4C9C84DD2AFB4B356FE9F`. Le SYS de référence a pour SHA-256 `581DCAACE05D5C1AC9512457FF50565ACA5D904D2C209BD3FC369CA4D4A0D2B1`. Le pilote installé a une signature Microsoft Hardware Compatibility Publisher valide. [Distribution officielle](https://community.openvpn.net/ReleaseHistory) |
| Wintun 0.14.1 | ZIP officiel au SHA-256 publié `07C256185D6EE3652E09FA55C0B673E2624B565E02C4B9091C79CA7D2F24EF51`. DLL AMD64 au SHA-256 `E5DA8447DC2C320EDC0FC52FA01885C103DE8C118481F683643CACC3220DAFCE`, Authenticode valide. [Distribution officielle](https://www.wintun.net/) |

TAP-Windows6 est sous GPL v2. Ce lot utilise le composant signé installé par son éditeur. Le MSI Kermaria ne l’embarque pas. Une future redistribution du pilote ou des outils du MSI OpenVPN doit tenir compte de leurs licences respectives. La licence jointe au ZIP Wintun couvre la DLL officielle distribuée avec une application utilisant l’API permise. Le pipeline MSI vérifie déjà la DLL et le texte de licence. [Licence TAP 9.27.0](https://github.com/OpenVPN/tap-windows6/blob/9.27.0/COPYING) · [Distribution et licence Wintun](https://www.wintun.net/)

## Résultats natifs et limites

| Essai | Résultat observé |
|---|---|
| Installation et suppression de TAP sous Windows 11 build 26200 avec Secure Boot actif | MSI signé, installation du seul composant TAP avec code 0, création d’une interface, pilote chargé et signature valide. Aucun service OpenVPN ajouté. Désinstallation code 0 et zéro interface TAP restante. Secure Boot toujours actif. HVCI inactif sur cette VM. |
| Échanges TAP dans les deux sens | Sur une autre VM Windows 11 isolée, deux ouvertures successives via le code Kermaria ont passé l’injection d’une requête ARP broadcast et la lecture de la réponse Windows, puis un écho IPv4 de 1 500 octets avec bit DF. Windows rapporte 2 ms et 0 ms de RTT. L’adresse temporaire a été retirée, le lien est revenu à l’état déconnecté et le réglage DHCP initial a été restauré. Secure Boot et HVCI inactifs sur cette VM. |
| Entrées-sorties Wintun | Avec la DLL officielle, création d’une carte, ouverture de l’anneau, route de test, écho IPv4 dans les deux sens, retrait PnP confirmé et route retirée. |
| IPv6 et multicast TAP | La suite en mémoire confirme que l’enveloppe Ethernet IPv6 multicast est remise intacte à TAP. Essai IPv6 natif de bout en bout restant. |
| VLAN access | Le chemin Kermaria accepte du trafic non taggé et la suite en mémoire confirme le rejet d’une trame 802.1Q sur ce chemin. Un port Hyper-V en mode accès VLAN 61 présente le trafic non taggé à l’invité. Aucun bail DHCP du VLAN 61 n’a été observé à travers Kermaria. |
| Trunk et conservation des tags | Non qualifiés. À la réception TAP 9.27.0 extrait le tag vers les métadonnées NDIS. À l’émission il peut reconstituer un en-tête selon les métadonnées et le réglage de priorité. Le chemin access Kermaria rejette les tags avant commutation. Le comportement du pilote en trunk doit être mesuré séparément par captures sur chaque frontière avec plusieurs VLAN autorisés. [RX TAP](https://github.com/OpenVPN/tap-windows6/blob/9.27.0/src/rxpath.c#L356) · [TX TAP](https://github.com/OpenVPN/tap-windows6/blob/9.27.0/src/txpath.c#L485) |
| Windows Server 2025 et HVCI | La VM de qualification portant le rôle de serveur exécute Windows 11, build 26200. La prise en charge de Windows Server 2025 et le chargement sous HVCI restent à vérifier. |
| Débit, pertes, durée de vie | Deux RTT de l’écho natif à l’intérieur de la VM. Le débit VPN, les pertes, la stabilité en charge, la reconnexion par TLS et le redémarrage SCM restent à mesurer. |
| Conflits et pontage | Création/retrait des adaptateurs de test et route Wintun retirée. Coexistence prolongée L2/L3, pont physique Npcap et DHCP distant non qualifiés. |

Le premier essai TAP a mis en évidence un écart dans le traitement des IOCTL par Kermaria. Le pilote renvoie un octet pour le changement d’état du lien. Le code a été corrigé pour traiter ce retour et soumettre les requêtes de contrôle en mode overlapped. La fermeture du périphérique laisse au pilote le retour à l’état déconnecté en cas d’erreur. Le premier verdict de nettoyage Wintun s’appuyait sur un inventaire réseau transitoire. Le contrôle de la seconde passe porte sur l’instance PnP exacte et la route.

Les tests locaux du client couvrent 15 contrôles de trames TAP, 17 contrôles du pont Ethernet en mémoire, les contrats de sélection, les profils, les racines et les tests L3 d’annulation et drainage. L’authoring MSI a exécuté 12 contrôles, dont un ignoré. Aucun nouveau MSI signé n’a été produit pendant ce lot.

## Recette décisive

Utiliser un banc privé avec un serveur Kermaria TLS et un DHCP indépendant, un client Windows 11 avec Secure Boot et HVCI actifs, puis une VM Windows Server 2025. Vérifier l’admission AD et certificat, les échanges ARP/DHCP/IPv4/IPv6, les captures de part et d’autre du pont, et la réinitialisation du lien après reconnexion et redémarrage SCM. Pour le trunk, tester d’abord le trajet brut TAP/NDIS et les tags entrants/sortants sur deux VLAN. Ce résultat décidera si l’architecture trunk peut rester sur TAP. Wintun est un composant IP et ne fournit aucune interface Ethernet taggée. [API Wintun](https://www.wintun.net/)

## Setup client avec TAP

Le Setup WiX enchaîne le MSI client signé et, si TAP est absent, le MSI officiel OpenVPN téléchargé depuis l’éditeur. Une transformation embarquée limite le MSI fournisseur à la fonctionnalité TAP et à son parent. Le code de construction vérifie le MSI fournisseur signé et son empreinte avant de générer la transformation. Une installation OpenVPN détectée sans TAP est laissée à sa procédure de maintenance.

Sur la VM Windows 11 isolée, Secure Boot actif, le Setup signé n’a pas été lancé car la chaîne de la PKI interne ne remontait à aucune racine approuvée dans l’invité. L’essai séparé du MSI fournisseur vérifié avec la transformation exacte a créé une interface TAP avec pilote de signature valide, sans ajouter de service OpenVPN ni d’interface DCO. La désinstallation a rendu le code 0 et retiré la carte. La chaîne Setup complète et l’installation sur un client déjà configuré restent à qualifier.
