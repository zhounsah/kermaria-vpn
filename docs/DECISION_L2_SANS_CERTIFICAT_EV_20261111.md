# Decision technique : L2 Kermaria VPN sans certificat EV

Date : 11 novembre 2026 (Europe/Paris)
Statut : architecture retenue comme candidate de developpement, PAS qualifiee pour livraison.

## Objectif
- Conserver Kermaria VPN comme VPN maison : controle des organisations, mTLS, politiques, transport QUIC/TLS 1.3, routage et console admin.
- Eliminer la dependance immediate au cout dun certificat EV pour les essais Windows avec Secure Boot actif.
- Ne pas deguiser le miniport NDIS Kermaria non signe en autre pilote, ni contourner un refus DevGen/PnP par une autre commande.

## Decision proposee
- L2 Windows : fournisseur TAP-Windows6 standard, NON modifie, deja signe par Microsoft, a consommer par le service utilisateur Kermaria apres verification du paquet et de la licence.
- L3 Windows : conserver le fournisseur Wintun deja present dans le projet, sans changer son pilote.
- Le miniport NDIS maison reste une piste R&D distincte, non requise pour le prototype 0.8 avec fournisseur tiers.
- Separateur obligatoire dans le code entre transport et fournisseur de carte. Ne pas reutiliser les IDs ROOT KERMARIAVPNLAB pour TAP0901.
- Une verification de signature ne constitue pas une autorisation pour gerer une carte appartenant a une autre application.

## Preuves locales existantes, lecture seule
- lab/evidence/openvpn-windows-dev-20261106/driver-signature-wpf.json : tap0901.sys SHA256 581DCAACE05D5C1AC9512457FF50565ACA5D904D2C209BD3FC369CA4D4A0D2B1.
- Signature Authenticode Valid, signataire Microsoft Windows Hardware Compatibility Publisher ; PnP TAP Windows Adapter V9 OK ; service tap0901 Running.
- lab/evidence/openvpn-windows-dev-20261106/preflight-wpf.json : SecureBoot On. Etat confirme dans postinstall-wpf.json.
- lab/evidence/openvpn-windows-native-20261106/verify_evidence.py : verification des preuves precedentes PASS au 11 novembre 2026 (aucun nouvel essai natif).
- Attention : le tunnel positif dans ces preuves etait OpenVPN Community en TUN L3, pas un tunnel Kermaria L2. Cette preuve demontre seulement le pilote tiers accepte.

## Points de code a adapter
- windows/client/Kermaria.Agent/ManagedEthernetLab.cs : decoupler la decouverte PilotMiniports, la liaison PnP et les sessions pour prendre un fournisseur Ethernet explicite.
- windows/client/Kermaria.Agent/ManagedEthernetPnP.cs et ManagedEthernetPnP.Create.cs : ne garder ces routines que pour le pilote maison ; jamais les reutiliser pour TAP sans contrat de proprietes.
- Ajouter un fournisseur TAP en espace utilisateur qui lit et ecrit des trames Ethernet avec controle strict d identite de carte, de longueur de trame, de droits et d etat.
- Reutiliser les controles d admission, le tunnel QUIC et le journal existants ; ne pas falsifier Connected ou l etat PnP.
- Ne pas utiliser IpOverEthernetAdapter pour simuler L2 : il ne supporte que IPv4 unicast et ne transporte pas ARP, DHCP ni diffusion Ethernet.

## Recette requise
1. Etablir sur VM jetable le paquet TAP exact provenant dune source officielle, son CAT Microsoft, son SHA256, les conditions de licence et la politique Secure Boot.
2. Developper un backend L2 independant du miniport Kermaria ; essais unitaires sur trames de diffusion, ARP, DHCP, flux autorises, rejeu, erreurs et cycle connexion/deconnexion.
3. Effectuer une installation uniquement dans un cadre autorise ; ne pas changer de canal pour contourner les refus DevGen precedents.
4. Tester la cohabitation L2 TAP et L3 Wintun pendant au moins 30 secondes, 10/10 sondes par chemin et 0 perte L3 durant la coupure volontaire du L2.
5. Prouver la restauration routes/DNS/adresses, puis le reenrolement, le changement de GUID et le redemarrage de service.
6. Rester NO-GO tant que le chargement, la capture des trames, le mTLS et les tests natifs ne sont pas reussis.

## Licences, distribution et cout
- Le pilote TAP-Windows6 est sous GPLv2 ; le fichier interface tap-windows.h beneficie aussi dune licence MIT. Examiner obligations de redistribution et licences avant paquet MSI.
- Installer un pilote tiers distribue et signe par son editeur ne requiert PAS que Kermaria obtienne une signature Microsoft pour SON propre SYS, puisque ce SYS ne serait plus distribue.
- Si Kermaria VPN choisit de distribuer son propre miniport noyau NDIS, le compte Hardware Developer et sa validation EV restent requis pour la voie Microsoft ordinaire.
- Aucune signature Microsoft de notre propre code, ni certification Windows Server, nest acquise dans cette decision.

## Sources
- https://github.com/OpenVPN/tap-windows6
- https://github.com/OpenVPN/tap-windows6/blob/master/COPYING
- https://learn.microsoft.com/en-us/windows-hardware/drivers/dashboard/code-signing-reqs
