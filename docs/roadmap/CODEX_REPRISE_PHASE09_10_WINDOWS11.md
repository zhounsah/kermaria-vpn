# Kermaria VPN - Relance Codex phases 9 et 10 Windows 11

La VM KVP-WDK-BUILD-LAB sur SRV-01 est le seul laboratoire Windows autoris├® pour la construction WDK.
Windows 11 Professionnel 25H2 est pr├®f├®r├® ├á Windows Server pour la construction.
EWDK local : C:\ISO\EWDK_ge_release_svc_prod1_26100_250904-1728.iso sur SRV-01.
Windows local : C:\ISO\fr-fr_windows_11_business_editions_version_25h2_updated_july_2026_x64_dvd_71bc1fef.iso sur SRV-01.
Les deux ISO sont d├®j├á attach├®es. Ne rien t├®l├®charger, ne pas calculer les hashes ISO.
Machine : 4 vCPU, RAM dynamique 2-8 Gio, VHDX 100 Go, Secure Boot et vTPM, vSwitch Private vSwitch-KVP-WDK-LAB.
La pr├®paration hors ligne de Windows a d├®but├®. Contr├┤ler DISM, BCD, VHD et OOBE avant toute tentative de compilation. Ne pas supposer OS op├®rationnel.
Ne pas connecter cette VM au LAN HOME.BZH ni ├á Internet.
Licence ou activation Windows 11 non v├®rifi├®e : ne pas pr├®sumer de droit commercial.

## PHASE 9 : priorit├® WDK r├®el
Apr├¿s v├®rification du syst├¿me invit├®, lancer LaunchBuildEnv.cmd depuis EWDK, relever cl /Bv et MSBuild /version, compiler Debug|x64 puis Release|x64.
Archiver les vraies erreurs WDK et les corriger. Ex├®cuter InfVerif sur INF; ne pas simuler SYS/INF/CAT ni annoncer un pilote installable.
Poursuivre en parall├¿le agent Windows SCM et IPC en laboratoire, API/Web et interface WPF; pr├®server les contr├┤les RBAC et le refus des ├®tats fictifs.

## PHASE 10 : pr├®paration, pas installation
Pr├®parer 2 VM Windows de test distinctes avec r├®seaux de contr├┤le s├®par├®s et aucun chemin direct; d├®finir package, signature, rollback et identifiants exacts.
L installation du pilote n├®cessite une nouvelle autorisation explicite de l utilisateur, apr├¿s pr├®sentation des cibles et du rollback.
Apr├¿s autorisation : Get-NetAdapter, deux NIC uniques, ARP OS r├®el, ping 3/3 A vers B et B vers A, TCP/UDP via le Hub L2 et QUIC Streams.
Ne pas d├®sactiver Secure Boot, HVCI ou vTPM et ne rien installer sur RDC-07 ou l h├┤te SRV-01.
Aucun changement sur SRV-24/25, SoftEther, UCG-Fiber, GPO ou VLAN de production.
Conserver les tests Rust, .NET, Web, C, documenter les limites et cr├®er des commits coh├®rents.

## Mise ├á jour constat├®e apr├¿s pr├®paration
- Windows 11 Professionnel 25H2 (index 5) a ├®t├® appliqu├® sur le VHDX de construction via DISM depuis l ISO locale.
- Chargeur UEFI BCDBoot cr├®├®, partition EFI contr├┤l├®e, VHDX d├®mont├® avant d├®marrage.
- vTPM activ├®, Secure Boot conserv├®, boot firmware sur VHDX.
- VM KVP-WDK-BUILD-LAB d├®marr├®e sur SRV-01 et pulsation Hyper-V OK.
- Fin OOBE, cr├®ation de compte local, ouverture de session, activation et ex├®cution EWDK NON v├®rifi├®es.
- Ne pas consid├®rer la compilation WDK comme accomplie ; v├®rifier acc├¿s invit├®, OOBE, outils et droits r├®els.
- La cr├®ation automatis├®e d un compte local a ├®t├® refus├®e par un contr├┤le de s├®curit├®; ne pas contourner ce refus.
