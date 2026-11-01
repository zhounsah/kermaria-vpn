# Phase 10 : option de prerecette A existant + B/serveur neufs (LAB_ONLY)

## Objet et etat
- Plan de reprise read-only, aucune creation de VM, de vSwitch, de VHDX, ni changement de configuration Hyper-V.
- But : obtenir une premiere preuve de trames Ethernet Windows A/B sans LAN direct, en reutilisant la VM Windows A deja disponible.
- Cette option est une prerecette fonctionnelle ; elle ne vaut PAS qualification finale Secure Boot/HVCI ou Windows Server 2025.

## Ressources existantes observees sur KERMARIA-SRV-01
- VM Windows A : KVP-P10-NDIS-TEST-01, Hyper-V UUID d581af1b-7270-4374-a5db-fe4f71283374, Running, 4 vCPU et 4 Gio de RAM attribues.
- Carte de controle du A : unique NIC raccordee a vSwitch-KVP-P10-NDIS-TEST, type Private, UUID b1d46dbf-e293-474a-a455-07abfa885d3d.
- Firmware A : Secure Boot Off, etat historique de la VM de test ; ne pas desactiver d autres protections.
- Le pilote candidat ancien reste le seul charge observe avant cette inspection ; pas de DATA_TRIAL installe.
- VHDX de A : chaine de checkpoints active, fichier AVHDX vu sous D:\VMs\KVP-P10-NDIS-TEST-01. Ne jamais copier, fusionner ou modifier cette chaine dans cette campagne.
- Checkpoint de retour arriere historique : PRE-PNP-KVP-CANDIDATE-801DC78 (UUID 70ce3e23-541a-41cf-bb02-15e7a4e0b5e4). Ne PAS restaurer ce checkpoint sans accord, car cela effacerait les travaux ulterieurs sur A.
- vSwitch-KVP-WDK-LAB est un autre commutateur Private distinct reserve a la compilation EWDK ; ne pas le reutiliser.
- Ressources observees au releve : environ 102,7 millions de Kio de memoire libre (environ 98 Gio) et 453623017472 octets libres sur D:. Mesures ponctuelles, sans garantie sur CPU/I/O ou future croissance AVHDX.
- Medias presents sous C:\ISO : Windows 11 Business 25H2 (8730361856 octets) et Windows Server 2025 (8615477248 octets). SHA-256, licence, activation et edition non verifies.

## Proposition cible, aucune ressource creee
- Windows A EXISTANT : KVP-P10-NDIS-TEST-01, controle 198.18.10.2/24, sans passerelle sur sa NIC Private existante. Le miniport Kermaria sera seul a porter 192.0.2.10/24 si et seulement si les gates de chargement sont valides.
- Windows B A CREER : KVP-P10-CLIENT-B, Gen2 2 vCPU / 6 Gio RAM / VHDX dynamique 64 Gio, unique NIC de controle sur le nouveau vSwitch-KVP-P10-B type Private, IP 198.18.20.2/24 sans passerelle.
- Serveur A CREER : KVP-P10-SERVER, Gen2 4 vCPU / 8 Gio RAM / VHDX dynamique 64 Gio, NIC 1 vers vSwitch-KVP-P10-NDIS-TEST (198.18.10.1/24), NIC 2 vers vSwitch-KVP-P10-B (198.18.20.1/24).
- Sur le serveur, IP forwarding, RRAS, ICS, NAT et bridge Ethernet restent inactifs. Les deux interfaces QUIC doivent etre explicites, pas en bind wildcard.
- B portera 192.0.2.11/24 UNIQUEMENT via le miniport Kermaria qualifie, sans route IP directe A/B.
- Les nouvelles VM conservent Secure Boot et vTPM ; la compatibilite HVCI et une signature de pilote acceptables restent a obtenir. A n a pas ces garanties : ne pas transformer une prerecette en attestation de securite.
- Le serveur ne doit pas utiliser les VM de production, le domaine HOME.BZH, un vSwitch externe ou le vSwitch EWDK comme transit.
- Avant toute creation, les noms KVP-P10-CLIENT-B, KVP-P10-SERVER, les deux dossiers D:\VMs correspondants et vSwitch-KVP-P10-B etaient absents du controle ; aucune collision observee.

## Gains et contraintes
- Cette topologie ne demande que deux nouvelles VM et un nouveau vSwitch, contre trois VM et deux vSwitch du plan initial.
- Budget logique VHDX nouveau : 128 Gio hors checkpoints, OS et fichiers temporaires. La place disponible doit etre recalculee avec une reserve suffisante.
- NE PAS cloner A : VHDX active en AVHDX et risque de duplication identite/materiel virtuel. Installer B depuis un media verifie.
- Aucune route directe entre les cartes de controle A/B ; le seul dialogue entre segments est le processus Kermaria QUIC sur les deux NIC serveur.
- Verification negative A vers IP de controle B et inversement, mais preuve principale par les rattachements des ports, routes et etat forwarding.

## Gates indispensables avant action
1. Approbation explicite pour creer UNIQUEMENT KVP-P10-CLIENT-B et KVP-P10-SERVER, leurs VHDX sous D:\VMs, et vSwitch-KVP-P10-B Private. Aucune approbation donnee par la seule preparation de ce document.
2. Verifier SHA et licences/activation des medias, budget RAM/disque avec checkpoints et l absence de collision des noms/chemins au moment des creations.
3. Pour A existant, prendre apres autorisation un checkpoint additionnel en identifiant UUID et etat de depart ; ne jamais ecraser ou restaurer automatiquement PRE-PNP-KVP-CANDIDATE-801DC78.
4. DATA_TRIAL : compiler la SOURCE EXACTE avec WDK sous la procedure d execution autorisee, recuperer binlogs, codes, SYS/PDB et SHA ; ne pas utiliser les anciens SYS.
5. Presenter au proprietaire les deux UUID, l image cible, les VHDX, les protections et le paquet signe pour une approbation DISTINCTE de chargement du pilote dans les seuls invites de test.
6. Valider sur vrai Windows : liens NDIS, instances/MAC, Pause/Halt, CLEANUP/renouvellement/revocation, Driver Verifier selon procedure et rollback sur erreur.
7. Preuve Ethernet : ARP Windows et ping -n 3 dans les deux sens via les IP VPN exclusivement, verifier absence de route directe ; traces QUIC/ARP/ICMP et versions cote serveur.
8. Refaire la recette sur un environnement avec les garanties Secure Boot/HVCI attendues avant de revendiquer une qualification finale.

## Retour arriere limite
- Ne detacher ni supprimer la NIC de controle de A avant validation de sa sauvegarde et de son acces par console Hyper-V/PowerShell Direct.
- Arreter le seul service de recette autorise, desinstaller le seul package identifie et comparer les PnP InstanceId.
- En cas de plantage, restaurer UNIQUEMENT le checkpoint neuf de la VM de test concernee apres autorisation ; aucun restore des VM HOME.BZH ou de la VM WDK.
- Si les chemins, UUID ou PublishedName reels manquent, ne pas improviser de retrait ni de suppression.

## Etat de ce document
- L inventaire hote, les UUID et les noms libres ont ete verifiees en lecture seule le 1er novembre 2026.
- Aucune configuration reseau de cette proposition n a ete appliquee ; aucun paquet charge ou test ping effectue.
- Voir docs/PHASE10-TOPOLOGIE-RECETTE-WINDOWS.md pour le plan a trois VM si la reutilisation de A est rejetee.
