# Phase 9 - Cha├«ne WDK et Windows
Statut: planifi├®e, aucune compilation WDK valid├®e.
VM: KVP-WDK-BUILD-LAB sur KERMARIA-SRV-01, 4 vCPU, 2-8 Go RAM, VHDX 100 Go, vSwitch Private.
ISO EWDK: C:\ISO\EWDK_ge_release_svc_prod1_26100_250904-1728.iso apr├¿s fin .crdownload.
Livrable: premi├¿re compilation Debug/Release r├®elle, diagnostics et INF v├®rifi├®.
Interdit: installation de pilote sans nouvelle autorisation; aucune modification HOME.BZH ou SoftEther.

## Pr├®paration machine
- Conserver le switch KVP-WDK-LAB exclusivement priv├® et la VM ├®teinte jusquÔÇÖ├á installation Windows valid├®e.
- Utiliser Windows 11 g├®n├®rique, jamais une ISO Golden Image HOME.BZH/CultureVap.
- T├®l├®charger lÔÇÖEWDK uniquement depuis Microsoft ; attendre la fin du fichier Chrome, relever taille et SHA-256, monter lÔÇÖISO en lecture seule.
- LÔÇÖEWDK doit ├¬tre lanc├® via LaunchBuildEnv.cmd et SetupVSEnv selon Microsoft.
- Enregistrer les versions cl /Bv, msbuild -version et la provenance du SDK/WDK.

## D├®veloppement et compilation
- Corriger les vrais diagnostics MSVC/WDK du miniport NDIS ; build x64 Debug puis Release.
- V├®rifier les callbacks, OID, TX/RX, concurrence, dur├®e de vie PnP et comportement IRQL.
- Examiner INF avec InfVerif; g├®n├®rer CAT uniquement apr├¿s contr├┤le des pr├®requis.
- Rassembler logs, binlogs, hashes SYS/INF/PDB/CAT et test de non-r├®gression Rust/.NET/Web.
- Compiler ne signifie ni installer ni prouver une carte fonctionnelle.

## Tests service Windows
- Sur une VM de test s├®par├®e et autoris├®e: cycle SCM, IPC LocalSystem vs utilisateur standard, DACL, reprise apr├¿s panne.
- Aucun service ni pilote install├® sur RDC-07, SRV-01 ou les VM de production.
- Git propre, commits isol├®s et ├®tat dÔÇÖimpl├®mentation actualis├®.
