# Bêta — première vague, travail en cours

Objectif utilisateur : paquet VPN utilisable pour une première vague, même sans les fonctions secondaires. RDC-07 doit accéder aux VLAN du catalogue ; les autres postes approuvés, au profil SERVEURS. Ces règles doivent être modifiables dans la console, pas codées dans les valeurs par défaut de l'application.

## Catalogue réel

Le connecteur UniFi fonctionne après correction de l'utilisateur : 15 réseaux lus, SERVEURS VLAN 100 et MGMT VLAN 90 identifiés. Les préfixes IPv4 ont été fournis par la capture de l'utilisateur. Données externes au code : `C:\Users\zhounsah\AppData\Local\KermariaVPN\BuildRuns\rc2-integration-20261107\beta-wave-01\catalogue-networks.json` : 15 réseaux, deux profils, affectation RDC-07 à son certificat réel. IPv6 hors périmètre de cette bêta.

## Code ajouté, non déployé en production

- Catalogue/profils/affectations éditables dans la section Politiques, stockage protégé versionné, révision attendue, idempotence, audit et refus par défaut.
- Droits réseau courts signés ECDSA P-256, liés aux certificats client et passerelle, aux IP/MAC/hub/ports/VLAN et à une révision. Le sous-réseau transporte les paquets, sans accorder une identité.
- Agent avec routes signées, protection du transport hors tunnel, vérification des paquets et refus des nettoyages ambigus.
- Passerelle Windows dédiée Wintun/WinNAT, sans bridge physique ni modification du forwarding physique. Un NAT partagé au pool explicite, propriété/journal/limites et quarantaine.
- Installateur neuf bêta : MSI signé et provisioning CMS séparé lié à la machine ; certificat/CNG, profils, updater et journaux. Son exécution native complète reste à qualifier.

## Preuves natives LAB obtenues

VM existantes uniquement : serveur `KVP-V213-SRV`, client `KVP-V213-C1`, cible `KVP-V213-C2`. Aucune modification du routage VLAN, d'AD CS, de SoftEther/OpenVPN ou de l'hyperviseur global de production. Les adaptations d'intégration invité sont limitées aux VM identifiées et restaurées après transfert.

1. Wintun → WinNAT → cible IPv4 → retour Wintun : réponse ICMP corrélée, puis NAT/adresse retirés et forwarding/DHCP de l'interface restaurés. `kernel-result-v6.json`, état `Clean`, NAT restant 0. C'est une preuve native de cette brique, pas encore QUIC.
2. Parcours complet client Wintun → QUIC → passerelle/NAT → réseau test : ICMP **3/3**, TTL 127, routes via la passerelle virtuelle. Deux destinations distinctes `10.253.77.2` et `10.253.78.2` ont répondu 3/3 avec le profil complet.
3. Profil modifié par l'API à la révision 2, SERVEURS uniquement : destination 77 reste 3/3, route 78 retirée et ping 78 échoue.
4. Sonde adversariale authentifiée en QUIC : paquet construit vers 78 sans respecter le codec client ; pas de réponse corrélée, et événement serveur `gateway_packet_refused v213-c1 2 incoming_policy_denied`. Le refus serveur est ainsi distinct de la seule absence de route cliente.

Les premiers essais en échec sont conservés avec leurs quarantaines. Défauts corrigés : partage de fichiers de bail entre .NET/PowerShell, identité Wintun fondée sur PnP/service/GUID plutôt que la description d'affichage, adresse automatique APIPA sur l'adaptateur neuf, normalisation des métriques de route par Windows, cohérence des versions d'assemblies, marge d'émission de 30 secondes pour NotBefore sans relâcher la vérification d'expiration.

Preuves : `C:\Users\zhounsah\AppData\Local\KermariaVPN\BuildRuns\beta-kernel-native-20261109\evidence`, notamment `kernel-result-v6.json`, `combined-client-ping-sixth.json`, `all-networks-native.json`, `servers-only-native.json`, `forbidden-packet-native.json`. Une première attestation de transfert a été corrigée après constat d'échec de Copy-VMFile ; elle n'est pas une preuve de transfert.

## Limites de livraison

Le MSI 0.4.0 signé HOME a été construit avant le nouveau routage : il constitue une base, pas la bêta LAN qualifiée. Les essais clients ont utilisé des binaires de diagnostic et n'attestent pas l'installation d'un MSI 0.4.1. Ne pas annoncer la vague prête avant assemblage cohérent, qualification native du bootstrap et vérification du retour arrière. Les routes de transport et les mises à jour/reboots demandent encore des contrôles de cette version.

Les nouveautés sont encore en source et en laboratoire ; SRV-25 reste à la version MGMT précédente. Le refus historique d'assemblage/déploiement du correctif d'affichage reste respecté ; les tests réseau natifs sont des expériences distinctes, pas une validation de ce déploiement refusé. Aucun poste réel n'a reçu le nouveau client automatiquement.

## Actualisation du 9 novembre 2026, 09:52 UTC — supersède les limites précédentes

La première vague sur SRV-25 n'est pas opérationnelle. Lecture native : quatre services historiques Kermaria Running ; aucune nouvelle passerelle GatewayBeta. Aucun client installé sur RDC-07. Le refus automatique antérieur du déploiement de la console reste respecté.

Le client signé HOME 0.4.1 est construit depuis 58e37edf, sources propres : MSI SHA-256 AB9BDE233E6C2A230A73A151B0A20776D5BF67C1162613E8CE6585DF0373892D. Le bundle CMS beta-client-delivery-0.4.1.zip, packaging 4556d4a9, inclut la provenance du MSI : SHA-256 FD1C2B9DEBB2890CD2FF0BEA7031B8E75C168579E1A8E121AD8CE1526A2536E6. Ce sont des candidats, pas une vague livrée.

Recette native du bootstrap sur Windows Server 2025 LAB, sans application cliente préexistante : CSR liée à l'UUID, clé CNG non exportable, émission par la CA LAB existante, association après CRL fraîche, MSI code 0, inventaire 0.4.1, fichiers installés signés HOME valides, services LocalSystem Auto/Running. Aucune connexion automatique. Identité de recette non admise au VPN. Retrait MSI code 0, services/programmes retirés, 11 fichiers d'état publics inchangés et clé conservée. Alias de transport de cet essai retiré. Cela ne prouve pas une installation neuve Windows 11, un nouvel update/reboot ou un poste réel connecté.

Défauts trouvés et corrigés avant installation : filtre anti-secrets rejetant à tort System.Private.CoreLib.dll ; résultats COM parasites dans la lecture MSI PowerShell 5.1. Les 133 contrôles sur fixtures et un contrôle COM natif du vrai MSI passent.

Recouvrement du transport testé nativement : droit incluant son réseau, exception /32 physique préexistante conservée, deux cibles ICMP 3/3 et Connected après plusieurs renouvellements. Création d'une exception neuve sur RDC-07 non qualifiée. Le dernier durcissement retire l'accès implicite aux services de la passerelle et borne intégralement les préfixes au RFC 1918 ; tests sur fixtures, sans nouvelle assertion de trafic natif pour ces derniers octets.

Preuves : C:\Users\zhounsah\AppData\Local\KermariaVPN\BuildRuns\beta-kernel-native-20261109\evidence ; transport-overlap-native.json, transport-overlap-status.json, bootstrap-client-request-native.json, bootstrap-install-native.json, bootstrap-installed-verification.json, bootstrap-uninstall-native.json.

L'utilisateur a signalé la durée excessive du travail. Ne pas ouvrir de nouvelle campagne générale ; recentrer la reprise sur la mise en service de la première vague et le blocage exact de déploiement.
