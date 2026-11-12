# Étude Kermaria VPN / SoftEther Neo6 — 12 novembre 2026

## Conclusion
GO pour étude de prototype en laboratoire, NO-GO pour production.
La source de SoftEther confirme que le service VPN n'est pas nécessaire pour l'accès direct à la carte Neo6, sous réserve de la carte installée, libre, d'une identité PnP vérifiée et des droits Windows. Le VPN QUIC/mTLS Kermaria peut rester autonome.

## Interface Neo6 attestée dans le code
- Sources : https://github.com/SoftEtherVPN/SoftEtherVPN/tree/master/src/Neo6
- API applicative : https://github.com/SoftEtherVPN/SoftEtherVPN/blob/master/src/Cedar/VLanWin32.c
- Périphérique de forme \\.\NEO_NEOADAPTER_%s_DEVICE ; événement Global\NEO_EVENT_NEOADAPTER_%s.
- Ouverture exclusive par CreateFile, puis OpenEvent ; échanges Ethernet par ReadFile et WriteFile.
- Format de buffer fixe : 412236 octets, jusqu'à 256 trames de 1600 octets dans une transaction.
- Le header expose des IOCTL, mais la voie NDIS6 effectivement utilisée par SoftEther repose sur IRP_MJ_READ/WRITE, et non sur un IOCTL de tunnel.
- NeoNdisOnOpen refuse un second utilisateur du même périphérique ; interdit d'ouvrir un adaptateur déjà utilisé par SoftEther.
- La MAC est décrite par NetworkAddress dans les INF SoftEther. Le backend Kermaria devra vérifier la MAC observée.

## Relevé RDC-07 lecture seule, 12/11/2026 12:29 Europe/Paris
- Windows 11 Entreprise, Secure Boot OFF (aucune preuve avec Secure Boot ON).
- 12 cartes VPN Client Adapter - VPN*, état PnP OK.
- 12 fichiers Neo6_x64_VPN*.sys installés : Authenticode Valid, signataire Microsoft Windows Hardware Compatibility Publisher.
- Exemple Neo6_x64_VPN.sys SHA256 54E74A7906AF47C2B07F0EA171973D6ABB123549A1C66CF0CC6F24EC5E55A237.
- Service SEVPNCLIENT en cours d'exécution. Aucun changement réalisé et aucun périphérique ouvert.

## Architecture proposée
Kermaria.Agent => backend L2 sélectionnable TAP ou Neo6 => trames Ethernet KVP3/QUIC/TLS1.3.
Wintun L3 reste indépendant. Le backend Neo6 doit vérifier pilote et signature, PnP, MAC et état de session, décoder les buffers groupés et fermer la carte après expiration de l'autorisation.

## Critères de qualification ultérieure
1. VM de laboratoire avec Secure Boot/HVCI inchangés et Neo6 officiel signé, sans carte en usage par le service SoftEther.
2. Ouvrir et fermer une carte dédiée, vérifier l'exclusivité, événement, tailles et format exact des buffers, refus des entrées corrompues.
3. Trafic bidirectionnel ARP/DHCP/ICMP Kermaria QUIC, mTLS, ACL, anti-rejeu, expiration TTL et arrêt propre.
4. L2 Neo6 et L3 Wintun simultanés ; aucun impact des routes initiales ni des cartes SoftEther existantes.
5. Mesurer débit, latence et CPU ; aucun résultat de performance n'existe pour Kermaria+Neo6.

## Licence et livraison
SoftEtherVPN public est sous Apache 2.0 : https://github.com/SoftEtherVPN/SoftEtherVPN/blob/master/LICENSE.
Avant redistribution, vérifier les conditions applicables aux pilotes binaires signés et les notices. Modifier le SYS ou l'INF invaliderait la signature CAT.
Ne pas créer de nouvelle carte, installer, renommer ou modifier les binaires signés ni les magasins de confiance pendant cette étape d'étude.

État final : faisabilité plausible depuis le code source, drivers Microsoft-signés constatés, mais aucune liaison fonctionnelle Kermaria+Neo6 testée.
