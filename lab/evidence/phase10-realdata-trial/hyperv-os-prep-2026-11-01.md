# Phase 10 ÔÇö preparation du laboratoire de trois roles (2026-11-01, LAB_ONLY)

## Perimetre et autorisation
- Autorisation utilisateur de creer et configurer des ressources isolees KVP sur KERMARIA-SRV-01, sans aucune interruption de production.
- Aucun nouveau branchement a un vSwitch externe, VLAN, SoftEther, RDS, GPO ou domaine HOME.BZH.
- Le client A est une VM LAB_ONLY preexistante, conservee sans restauration de checkpoint ni changement du pilote.

## Inventaire reel Hyper-V
- Client A : KVP-P10-NDIS-TEST-01, ID d581af1b-7270-4374-a5db-fe4f71283374, switch vSwitch-KVP-P10-NDIS-TEST (Private, ID b1d46dbf-e293-474a-a455-07abfa885d3d).
- Client B : KVP-P10-CLIENT-B, ID 6ccfd791-95fb-407e-8836-0f16d4f20d7e, Gen2, 2 vCPU, RAM fixe 6 Gio, VHDX dynamique 64 Gio sous D:\VMs\KVP-P10-CLIENT-B, unique NIC sur vSwitch-KVP-P10-B.
- Serveur : KVP-P10-SERVER, ID c31f4734-7a60-4851-8925-a4c70175a0e1, Gen2, 4 vCPU, RAM fixe 8 Gio au demarrage, VHDX dynamique 64 Gio sous D:\VMs\KVP-P10-SERVER ; NIC A sur ancien switch prive, NIC B sur nouveau switch prive.
- Nouveau switch B : vSwitch-KVP-P10-B, type Private, ID f0e42b40-096d-4807-aa63-e3dc077f5a96.
- Client B et serveur : Secure Boot On template MicrosoftWindows, vTPM On, demarrage automatique Nothing et arret automatise ShutDown.
- BIOS UEFI des nouvelles VM : DVD ISO en premier. ISO Windows 11 Business 25H2 monte sur B, ISO Windows Server 2025 monte sur serveur.
- Media Windows 11 : install.wim index 5 = Professionnel ; Windows Server 2025 : index 2 = Standard Experience utilisateur. La signature/l empreinte SHA256 complete des ISO n est pas encore verifiee, un calcul a expire apres limite de session.
- VM B et serveur : Running depuis le demarrage manuel ; disques initialement vierges et absence de pulsation Windows au releve de 18h50-19h00. L installation des OS n etait PAS prouvee a cet instant.
- L utilisateur a propose de terminer lui-meme Windows Setup sur ces deux VM pendant la preparation technique par l agent.

## Plan IP apres OS
- Segment A : 198.18.10.0/24. Client A controle 198.18.10.2, serveur controle A 198.18.10.1.
- Segment B : 198.18.20.0/24. Client B controle 198.18.20.2, serveur controle B 198.18.20.1.
- Aucune passerelle par defaut, aucun DNS de production, aucun routage A/B ni bridge/NAT/ICS.
- Seules les cartes de controle Hyper-V sont configurables. Les miniports Kermaria restent sans adresse VPN tant que le pilote DATA_TRIAL n est pas qualifie.
- Carte A Hyper-V MAC 00155D00D446 ; carte B MAC 00155D00D449 ; NIC serveur A MAC 00155D00D44A et NIC serveur B MAC 00155D00D44B au releve. Les MAC sont revalidees avant application.

## Outils de preparation
- scripts/Phase10-Inspect-PrivateLab.ps1 : audit read-only strict des trois UUID VM, deux UUID de vSwitch, NIC par segment, firmware, tpm, etat et disques. Teste sur RDC-07, topologie conforme.
- scripts/Phase10-Inspect-PrivateLab.ps1 -Guests : apres installation, collecte en PowerShell Direct OS, domaines, cartes, IP, routes et forwarding ; requiert credentials locaux chiffres.
- scripts/Phase10-Configure-PrivateLab.ps1 -Role ClientA|ClientB|Server : preview sans mutation ; le mode -Apply est distinct et n agit que sur les IP privees apres controle UUID/switch/MAC, sous mot de passe local crypte DPAPI.
- Trois previews (A, B, serveur) executees avec succes ; test -Apply sur B a refuse correctement de continuer faute de credentials (AUCUNE mutation).
- Les fichiers CLIXML de mots de passe appartiennent au compte Windows RDC-07 et ne sont jamais ajoutes au depot.
- Le modele d activation serveur requiert absence de route par defaut et DomainMember=false, et valide les MAC Hyper-V avant chaque action.

## Blocages et conclusions
- Le client B et le serveur doivent terminer Windows Setup avant execution du provisionnement IP.
- Les empreintes SHA256 completes des ISO et l etat des licences restent non verifies.
- DATA_TRIAL actuel sans compilation WDK exacte verifiee, pas de package ni installation, et aucune preuve ARP/ICMP/QUIC Windows a deux clients.
- La phase 10 reste ouverte. Aucun resultat de transfert reseau ou de lien NDIS Connected n est revendique.
