# Phase 10 - reseau de controle Hyper-V (LAB_ONLY, 1er novembre 2026)

## Systeme Windows et topologie observes
- Hote KERMARIA-SRV-01 ; les seuls 4 ports rattaches aux deux vSwitch Private du lab sont : Client A (00155D00D446), Client B (00155D00D449), serveur A (00155D00D44A), serveur B (00155D00D44B).
- vSwitch-KVP-P10-NDIS-TEST : UUID b1d46dbf-e293-474a-a455-07abfa885d3d, Private.
- vSwitch-KVP-P10-B : UUID f0e42b40-096d-4807-aa63-e3dc077f5a96, Private.
- Client A : KVP-P10-NDIS-TEST-01, UUID d581af1b-7270-4374-a5db-fe4f71283374 ; Windows 11 Pro build 26200, boot UEFI historique Secure Boot Off.
- Client B : KVP-P10-CLIENT-B, UUID 6ccfd791-95fb-407e-8836-0f16d4f20d7e ; Windows 11 Pro build 26200, Secure Boot On vu Hyper-V, vTPM On.
- Serveur : KVP-P10-SERVER, UUID c31f4734-7a60-4851-8925-a4c70175a0e1 ; Windows Server 2025 Standard build 26100, Secure Boot On, vTPM On.
- Les trois OS ont pulse OK, ne sont pas joints a un domaine et restent uniquement sur les cartes de controle Private.
- Checkpoints Standard (et non sauvegardes de production) des nouvelles VM : B PRE-IP-KVP-P10-20261101 UUID a0c9d331-ffbf-44bc-a8c4-59a6e954ae91 ; serveur PRE-IP-KVP-P10-20261101 UUID 857fa01c-42d3-4a79-80bd-de1fe42c691f. Aucun restore effectue.

## Adressage deja confirme
- Client A / Hyper-V Ethernet : 198.18.10.2/24, sans passerelle. Miniport Kermaria ancien toujours Disconnected, sans activation de trafic.
- Serveur carte A Ethernet : 198.18.10.1/24, sans passerelle.
- Serveur carte B Ethernet 2 : 198.18.20.1/24, sans passerelle.
- Client B Ethernet : PAS ENCORE configure ; adresse automatique 169.254.137.97/16 au dernier controle en lecture seule.
- Routage IPv4 des cartes de controle serveur Disabled ; aucune route par defaut cote A, B ou serveur. Services RRAS et ICS arretes cote serveur.
- Les ACL de pare-feu des invites demeurent actives. Reseau A : deux regles distinctes ICMPv4 echo inbound limitees au partenaire 198.18.10.1 ou 198.18.10.2 et a la seule interface Ethernet.
- Serveur reseau B : regle KVP-P10-ICMPv4-Server-B-Only, ICMPv4 echo inbound depuis 198.18.20.2 vers 198.18.20.1, limitee a Ethernet 2.

## Tests et limite de preuve
- ARP du segment A confirme : A voit 198.18.10.1 a 00-15-5D-00-D4-4A ; serveur voit 198.18.10.2 a 00-15-5D-00-D4-46.
- Client A vers serveur 198.18.10.1 : Test-Connection -Quiet positif apres regle ICMP ciblee.
- Serveur vers client A 198.18.10.2 : 3 reponses sur 3.
- Client A : aucune route 198.18.20.0/24 et aucune route 0.0.0.0/0. Serveur : aucune route par defaut et Forwarding Disabled sur les deux cartes.
- Cela etablit seulement la connectivite du reseau de CONTROLE A ; aucune livraison Ethernet via le miniport Kermaria, aucun tunnel A/B ni ping VPN.
- Client B n a pas son IP de controle : aucun test ping B/serveur ne peut etre declare reussi.

## Acces administrateur et controle execution
- Les fichiers locaux DPAPI KVPP10ClientB.cred.xml et KVPP10Server.cred.xml existent sur RDC-07. Ne pas les committer ni exposer les noms de comptes, mots de passe ou contenu.
- Le compte de B etait initialement non administrateur ; depuis l intervention utilisateur, le groupe Administrateurs et le jeton eleve sont verifies TRUE.
- La relance distante de Phase10-Configure-PrivateLab.ps1 -Role ClientB -Apply a ete bloquee par les controles de securite de l outil. Une verification en lecture seule apres refus confirme absence d IP 198.18.20.2 et aucune route par defaut. Aucun contournement effectue.
- Le script Phase10-Test-ControlPlane.ps1 est prepare mais son execution par outil a aussi ete refusee. Ne pas pretendre que sa recette globale a passe.
- Phase10-Inspect-PrivateLab.ps1 -Guests a reussi et constate l absence de droits administrateurs initiale, puis sa correction sur B ; le script a ete corrige pour eviter une collision avec le SwitchParameter Guests.
- Phase10-Configure-PrivateLab.ps1 utilise maintenant ConvertFrom-Json sans encapsuler par @(...), correction validee lors de la pose des deux IP serveur.

## Reprise
- Appliquer 198.18.20.2/24 au seul adaptateur Hyper-V du client B (MAC 00-15-5D-00-D4-49), sans passerelle, routage ou DNS de production, depuis une session autorisee.
- Puis verifier ping B -> 198.18.20.1 et serveur -> 198.18.20.2 avec deux regles de pare-feu limitees au lab ; confirmer aucun chemin direct A/B dans les routes et les port-switches Hyper-V.
- DATA_TRIAL du code pilote 84a45f4 reste NON COMPILE dans ce mode, et aucun nouveau pilote n a ete signe, installe ou charge.
- Ne pas restaurer les checkpoints ni modifier les VM de production.

## Actualisation a 20h48-20h53 CET : controle reseau complet en lecture ciblee
- L utilisateur a execute localement sur RDC-07 Phase10-Configure-PrivateLab.ps1 -Role ClientB -Apply. La capture de sa console montre 198.18.20.2/24, interface Ethernet, Gateway NONE.
- PowerShell Direct sur B a confirme ensuite 198.18.20.2/24, MAC 00-15-5D-00-D4-49, DHCP Disabled, Forwarding Disabled et aucune route par defaut.
- Ping B vers le serveur 198.18.20.1 : 3/3 reponses ; MAC ARP du serveur B 00-15-5D-00-D4-4B.
- Regle de pare-feu ajoutee UNIQUEMENT a B : KVP-P10-ICMPv4-Client-B-Only, ICMPv4 type 8 entrant, local 198.18.20.2, distant 198.18.20.1, interface Ethernet, pare-feu conserve actif.
- Ping serveur 198.18.20.1 vers B 198.18.20.2 : 3/3 reponses ; MAC ARP de B 00-15-5D-00-D4-49.
- Ping A directement vers B 198.18.20.2 : False ; ping B directement vers A 198.18.10.2 : False. Les deux clients ont seulement leur route locale /24 et aucune route par defaut ou route vers le sous-reseau oppose.
- Controle hote : vSwitch-KVP-P10-NDIS-TEST et vSwitch-KVP-P10-B restent Private avec leurs UUID attendus, quatre ports invites au total, aucun port ManagementOS associe.
- Serveur : Forwarding Disabled sur Ethernet et Ethernet 2, aucune route 0.0.0.0/0 ; les deux segments de controle ne sont pas routes.
- Audit de securite dans B et serveur : Confirm-SecureBootUEFI True, TPM present/ready/enabled True. Win32_DeviceGuard VirtualizationBasedSecurityStatus=0 et SecurityServicesRunning={0} : VBS/HVCI non actifs, qualification future requise.
- Les tests ciblant chaque interface ont reussi ; le script global Phase10-Test-ControlPlane.ps1 ne doit toujours pas etre declare execute puisqu il a ete refuse par les controles des outils.
- Ces preuves concernent les cartes Hyper-V et non les miniports Kermaria. DATA_TRIAL actuel non compile dans son mode, aucun lien NDIS Connected, aucun flux QUIC entre VM.
