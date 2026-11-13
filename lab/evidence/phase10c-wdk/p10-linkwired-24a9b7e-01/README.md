# Phase 10 - WDK r├®el du mod├¿le de liaison et cycle de vie NDIS (LAB_ONLY)

## Provenance exacte
- Commit source : `24a9b7edc05a940e98ee391de49fc18e88385564`.
- Archive source fig├®e dans la VM WDK : SHA-256 `3CB10966358841865A96074CD99404203D0019311C1E3D84A40DAC4492DBB76B`.
- VM de compilation : KVP-WDK-BUILD-LAB, Hyper-V UUID `e44d8b9f-0649-47e4-be63-065f9a761631` ; r├®pertoire `C:\LAB_ONLY\wdk-p10-linkwired-24a9b7e-01`.
- EWDK Windows SDK 26100 / Visual Studio Build Tools ; aucune interface r├®seau de production.
- `SignMode=Off` ; `DriverInstallAttempted=false` ; INF inchang├®.

## R├®sultats compilateur WDK
- Build standard Debug : **code 0**, 0 avertissement, 0 erreur.
- Build standard Release : **code 0**, 0 avertissement, 0 erreur.
- Build candidat Debug : **code 0**, 0 avertissement, 0 erreur.
- Build candidat Release : **code 0**, 0 avertissement, 0 erreur.
- InfVerif /w : **code 0**, `INF is VALID`.
- SHA-256 du SYS candidat Release : `03004C56A7FD708DEB7D86BA0733161C507476CCF99253FA1AC9F63F2EB6C5C3` ; conserv├® dans la VM WDK, non install├®.

## Preuves compl├¿tes r├®cup├®r├®es et v├®rifi├®es
- **28 fichiers bruts** (quatre `.binlog`, quatre journaux build, codes de sortie, `summary.json`, INF, versions des outils et batch de lancement).
- Transfert en petits lots via PowerShell Direct ; chaque fichier a eu son SHA-256 compar├® entre la VM WDK et la copie RDC-07.
- Le SHA-256 de `summary.json` est `36493C2258D1268C4F5D663413123B449D9F31E83D187D03252BE417E2545717`, rev├®rifi├® directement dans la VM.
- Inventaire local exact de 28 noms, tailles et SHA-256 : `files-sha256.json`. Le manifeste lui-m├¬me ne contient aucun secret.

## Ce que cette r├®vision impl├®mente
- `kvp_link_admission_lab.c/.h` : barri├¿re d ├®tat avec g├®n├®rations, admission QUIC interne, bail local et v├®rification des consommateurs TX/RX ; invalidation fail-closed.
- `ndis_skeleton.c` : initialisation et destruction du verrou ; invalidation sur Pause, Shutdown et Surprise Remove ; Remove sur Halt ; Restart pr├®pare une nouvelle g├®n├®ration vide sans Connected.
- Tests WSL/GCC ASan/UBSan : 14 bancs C passent, plus contr├┤le statique des points d int├®gration.
- **Aucun IOCTL ou service ne fournit encore des signaux fiables de fin d admission QUIC ├á cette barri├¿re.** `KvpNdisIndicateLinkStateLab` n a toujours pas de caller r├®el.
- Le mod├¿le de readiness compile et participe aux callbacks NDIS, mais **ne d├®clare jamais Connected** et n a pas ├®t├® test├® sous Driver Verifier dans cette version.

## Limites de qualification
- Les quatre configurations standard et candidat WDK n activent PAS la variante `KvpLabRealDataTrial=true`.
- Aucun nouveau pilote n a ├®t├® sign├®, copi├® vers les VM clientes, install├® ou charg├®. Les VMs clients conservent leur pilote de test ant├®rieur.
- Aucune trame ARP ou ICMP n a encore travers├® le miniport Kermaria, et aucune nouvelle communication QUIC active A/B n est revendiqu├®e.
- Avant installation : compilation exacte DATA_TRIAL autoris├®e, tests NDIS Pause/Halt/CLEANUP/├®ch├®ance sur Windows, s├®curit├® du lien Connected/Disconnected, rollback et tra├ºabilit├®.
- Les r├¿gles de production HOME.BZH, AD, VLAN et SoftEther restent inchang├®es.
