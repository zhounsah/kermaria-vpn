# Phase 10 - WDK apres correction des compteurs TX (LAB_ONLY)

- Source exacte : 84a45f4b897637443c7911ae38877a0d7e6feaa3.
- Archive source SHA256 : A674E5F8E6410CB15A2BF427F1AD4EB9F46780040CC2646727C58E2563BCB6BD.
- VM de build : KVP-WDK-BUILD-LAB, Hyper-V ID e44d8b9f-0649-47e4-be63-065f9a761631 ; aucun adaptateur ou service de production modifie.
- EWDK/SDK 26100, SignMode=Off ; code candidat et standard dans des sorties separees.
- Debug x64 : 0 ; Release x64 : 0 ; candidat Debug x64 : 0 ; candidat Release x64 : 0.
- Quatre journaux : 0 avertissement et 0 erreur ; INF verifie /w /v, code 0 et INF is VALID.
- SYS candidat Release : 50176 octets, SHA256 486E7975E17538E65B5E5540B6E6C4409DE428B89C7855439A437AA26EF8F0EE.
- Aucun SYS signe, aucun package installe ni charge et aucune modification de la VM de test KVP-P10-NDIS-TEST-01.
- La variante KvpLabRealDataTrial=true ne fait PAS partie de ce run.

## Preuves
- Manifeste summary.json lu depuis la VM et revu sur RDC-07 ; SHA de l INF concordant avec manifeste.
- Codes de sortie .exitcode, logs Debug/Release et candidats, InfVerif, et quatre binlogs recopies depuis la VM avec verification SHA256.
- La session de collecte initiale a atteint la limite 60 s ; les commandes WDK ont pourtant termine (codes et journaux verifies ensuite en lecture seule).
- Pas de preuve NDIS Windows TX/RX, ni transfert QUIC ni ping ARP Windows ; phase 10 non terminee.
