# Phase 10 - binaire serveur LAB_ONLY dans Windows Server 2025

## Source et identite
- Source Rust du binaire : commit 1ef62603e6e41db92b0e304c116f00348c2f01cd ; binaire Release Windows natif `kvp-server-lab.exe`, 8538624 octets, SHA256 F03CE6DEF5C6EF25E8E2299971E564A011997F3E31F4CA5DAE1F9B5EC6E25BDC.
- RDC-07 : copie originale sous `%TEMP%\kvp-p10-server-1ef6260\release\kvp-server-lab.exe`, SHA256 conforme au manifeste de compilation.
- Hote Hyper-V : uniquement KERMARIA-SRV-01, dossier `D:\VMs\KVP-P10-SERVER\LAB_ONLY-PACKAGE\kvp-server-lab-1ef6260.exe` ; copie via PowerShell remoting, SHA256 recalcule sur hote et conforme. Un vieux binaire `kvp-server-lab.exe` stage sur hote depuis une autre revision doit etre ignore.
- Invite cible : VM KVP-P10-SERVER, Hyper-V UUID c31f4734-7a60-4851-8925-a4c70175a0e1, Windows Server 2025 Standard 26100, NIC A et B uniquement sur commutateurs Private, adresses 198.18.10.1/24 et 198.18.20.1/24, aucune passerelle ni forwarding IPv4.
- Transfert par `Copy-Item -ToSession` sur une session PowerShell Direct avec compte administrateur local DPAPI ; aucun autre invite concerne.
- Chemin dans invite : `C:\LAB_ONLY\KermariaVPN-Phase10\kvp-server-lab-1ef6260.exe`, 8538624 octets ; SHA256 releve independamment DANS L INVITE = F03CE6DEF5C6EF25E8E2299971E564A011997F3E31F4CA5DAE1F9B5EC6E25BDC.

## Essai de chargement sans service
- Binaire execute sur l invite SANS parametres reseau ni certificats. Code de sortie 1 et sortie JSON `startup_failed` avec le texte Usage du serveur. Ce resultat est attendu : la validation du format CLI refuse un demarrage incomplet avant bind.
- AUCUN service Windows SCM installe ou demarre, aucun listener QUIC/UDP active lors de cet essai, aucun pilote NDIS nouveau et aucune modification de production.
- Cette preuve est un smoke test de chargement exe Windows natif et d integrite du transfert, PAS une preuve de service disponible, QUIC entre VM ou VPN.

## Suite
- Provisionner dans invite, uniquement sous ACL strictes, CA et certificats mTLS de labo, politique Ed25519 signee, journal anti-rejeu preprovisionne, cle HMAC 32 octets.
- Valider les binds uniquement sur 198.18.10.1 et 198.18.20.1, verifier les endpoints par PID et fermer la session ; aucune adresse wildcard.
- DATA_TRIAL exact pilote toujours non compile/qualifie ; ne pas installer le pilote sans validation du cycle NDIS Pause/Halt.
