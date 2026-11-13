# Kermaria VPN 0.8 - TAP-Windows6 L2 / QUIC KVP3 / Wintun L3

11 novembre 2026, Europe/Paris. Architecture LAB_ONLY, non livrable.

## Code raccorde dans le client
- TapWindows6NativeDevice.cs : verification du pilote TAP, de la signature via SHA256 connu, de PnP/WMI, de GUID, MAC et LUID ; ouverture du peripherique TAP deja installe et media link.
- TapWindows6FrameTransport.cs : envoi/reception unitaire de trames Ethernet, validation, bornage et admission avant/apres les E/S.
- TapWindows6QuicBridgeLab.cs : pompes L2 bidirectionnelles via FrameBridgeLab vers QuicTransportLab KVP3 TLS1.3 mTLS. Regles source/destination MAC ; refus du VLAN trunk non autorise.
- Verification de session KVP3 : organisation, hub, port, VLAN, MAC, session, revision et TTL ; garde de revocation meme quand aucun trafic ne circule.
- TapWindows6LabStart.cs : activation LAB_ONLY explicite --tap-lab-once avec manifeste machine protege, controle de l UUID SMBIOS et du profil de service.
- Les chemins NDIS maison restent separes. Wintun L3 existant n a pas ete modifie.

## Preuve native Windows concernant TAP (sans VPN actif)
- Hote : KERMARIA-SRV-01.home.bzh ; VM jetable KVP-NDIS080-LOAD-LAB-20261111 ; VMId ab807f94-6e74-4c11-88a7-c3fa9dfb129c.
- vSwitch KVP-NDIS080-PRIVATE, type Private ; checkpoint PRE-TAP-WINDOWS6-20261111 ID 7357f5eb-3672-4b19-bc06-fa52e09f792b.
- ISO Windows 11 Professional build 26200 ; Secure Boot ON ; aucun TESTSIGNING, aucune route par defaut.
- MSI official OpenVPN 2.7.8-I002 SHA256 33104DD02C48CBA172612882B1AF6276422B1B4340D4C9C84DD2AFB4B356FE9F, Authenticode Valid/OpenVPN Inc.
- Installation MSI fonctionnalite Drivers.TAPWindows6 avec retour 0. Pas de VPN OpenVPN lance.
- Pilote tap0901.sys SHA256 581DCAACE05D5C1AC9512457FF50565ACA5D904D2C209BD3FC369CA4D4A0D2B1 ; signature Valid par Microsoft Windows Hardware Compatibility Publisher.
- PnP ROOT\NET\0001 / TAP-Windows Adapter V9 / OK, GUID {4BE5D8FC-F167-4DA5-8EC9-3520031306DA}, MAC native 00-FF-4B-E5-D8-FC ; interface OpenVPN TAP-Windows6 Disconnected.
- Il n y a pas de preuve de trames passees par Kermaria ni de connexion mTLS Kermaria dans ce controle.

## Blocage natif confirme
- La MAC native de TAP commence par 00, alors que AuthorizedSessionProfileLab impose une MAC locale commencant par 02 pour le profil et l admission KVP3.
- Une demande de modification MAC avancee a ete bloquee par les controles de securite de la plateforme avant execution. Pas de nouvelle tentative par compte, registre, outil ou canal different.
- La session Kermaria KVP3 ne peut pas etre annoncee Connected tant que la MAC du TAP et l identite admise ne concordent pas.
- Le relais mTLS et une VM pair avec TAP+Wintun n ont pas ete qualifies dans cette recette.
- Un flux TAP reel, une attribution DHCP, un reenrolement, et le test de coexistence L2/L3 sur le meme Windows n ont donc pas ete observes.
- Aucune protection Windows desactivee et aucune VM de production modifiee.

## Tests de code executes sur RDC-07
- Build Kermaria.Agent Release : 0 avertissement, 0 erreur.
- TAP frame transport en memoire : 15 controles PASS.
- TAP/QUIC avec interfaces en memoire : 15 controles PASS, y compris expiration/revocation sans trafic, liaison de session et refus de trames falsifiees.
- Kermaria.Agent.Tests standard : PASS.
- L3WintunBridge.Tests : PASS apres ajout des references de projets et ProtectedData manquantes (tests de doubles, pas L3 natif).
- Kermaria.ManagedAdapters.Tests : PASS sur une sortie de publication isolee. Le meme test dans le repertoire de build historique avait produit UnauthorizedAccessException File.Move sur un journal ; une cause definitive nest pas etablie.
- Ne pas convertir ces PASS en une preuve de trafic Windows reel ou de performance QUIC.

## Criteria de recette a conserver
1. Alignement autorise de la MAC native TAP avec la MAC du profil KVP3, sans contourner le refus de modification precedent.
2. Pair KVP3 avec identites mTLS et revocation reelle, sous reseau prive verifie.
3. Deux flux actifs L2 TAP et L3 Wintun en meme temps 30 secondes sur une seule VM, chacun avec 10/10 reponses et sans chemin direct.
4. Couper uniquement L2 : aucune perte de sonde L3, retrait exact des adresses, routes et DNS L2.
5. Reenrolement apres changement de LUID, DHCP isole, static IPv4, preservation des interfaces initiales, controle de restauration du checkpoint.
6. Controle licences TAP-Windows6 GPLv2 et redistributions avant integrer dans un MSI Kermaria.

## Etat
- Integration logicielle candidate compilee ; pilote TAP tiers signe et installe sur VM jetable.
- L2/QUIC natif Kermaria NON qualifie, L2/L3 simultane natif NON qualifie, version 0.8 NON PUBLIABLE.
- Branche main preservee ; commit uniquement de ces fichiers sur codex/managed-adapters-20261111.
