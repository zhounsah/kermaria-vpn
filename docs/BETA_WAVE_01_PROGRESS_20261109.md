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
