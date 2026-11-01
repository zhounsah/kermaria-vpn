# Kermaria VPN - Plan de reprise apres phase 10B

Etat fige le 1er novembre 2026 : main 3757d22 ; pilote WDK dff4732.
Validations acquises : Debug et Release WDK x64 reussis, InfVerif valide, CAT non signe.
Limites : controles IRP et IOCTL fermes, data gate non relie, aucun pilote charge, aucun tunnel Windows.

## 10C - Securite et duree de vie du controle noyau
Decrire ownership du controle NDIS, provenance du jeton CREATE, SID de service, ACL, lien fichier vers instance PnP et rundown concurrent.
Gate G1 : invariant et machine a etats audites, tests negatifs et concurrents, WDK Debug/Release et InfVerif.
Ne pas activer les IOCTL TX/RX tant que la preuve de securite reste insuffisante.

## 10D - Data plane pilote/service/QUIC
Raccorder NBL TX, file bornee, IOCTL authentifies, RX NDIS, agent Windows et QUIC TLS 1.3.
Tester annulations, arret service, saturation, generations, refus inter-organisations et absence de faux etat connecte.
Gate G2 : code et contrats integres et valides sans installation ; distinguer stubs et vrai Windows.

## 10E - Signature et environnement de qualification
Identifier la voie de signature Microsoft applicable a Windows 11 et separement a Windows Server 2025.
Le CAT non signe ne permet pas le chargement sous Secure Boot et HVCI. Aucun contournement des protections.
Prevoir deux VM clientes sur deux vSwitch Private distincts et un serveur lab reliant leurs controles sans chemin direct A vers B.
Inventorier capacite RAM/CPU/IO, droits de Windows, comptes, checkpoints, UUID et plan de rollback.
Gate G3 : paquet signe et accepte, cibles identifiees et tests prealables documentes.
Autorisation explicite avant creation ou demarrage de VM ; demande distincte pour installation du pilote.

## 10F - Premiere carte NDIS dans une VM jetable
Apres gates G1 G2 G3 et approbation distincte, installer seulement sur la VM cible nommee avec UUID verifie.
Controler Get-NetAdapter, MAC, OID, MTU, pause/restart, PnP, service autorise, crash/reboot et rollback.
Gate G4 : adaptateur Windows stable et utilisable par agent, pas uniquement visible.

## 10G - Premier tunnel entre deux Windows
Verifier absence de chemin direct A vers B avant et pendant le test.
Demonstrer trames ARP de piles Windows, ping 3/3 dans les deux sens, TCP UDP, isolation organisations et reconnexion.
Gate G5 : traces reseau et preuves de passage dans le tunnel authentifie.

## Regles de reprise
Ne pas lancer 10C pendant la nuit ; la prochaine session ne lance que 10C.
Quatre sous-agents sans modifications concurrentes : ownership/rundown, securite CREATE/FILE_OBJECT, tests adversariaux, veille Microsoft/signature.
Sol produit d abord une decision architecture et un tableau de risques, puis implemente par commits bornes.
Apres chaque integration significative : WDK Debug/Release, InfVerif, tests C Rust .NET Web concernes et preuves honnetes.
Ne pas refaire les campagnes WDK 9 10A 10B ni hacher les ISO.
Aucune installation ni chargement sur RDC-07, SRV-01, SRV-24/25, SoftEther ou reseau production.
Ne pas modifier GPO, VLAN, UCG-Fiber, Secure Boot, vTPM ou HVCI.
Hors perimetre : VPN HA production, IKEv2, OpenVPN, bridges VLAN physiques, distribution commerciale.

## Prochaine session
1. Lire ce plan et docs/ETAT_IMPLEMENTATION.md puis les notes CONTROLE-LAB.md et DATA-GATE-LAB.md.
2. Completer les invariants de securite et le modele du rundown sans activer le controle.
3. Traiter 10C avec sous-agents ; bloquer 10D si Gate G1 echoue.
4. Rendre un rapport distinguant implemente, compile, teste sous stubs, teste reellement et non verifie.
