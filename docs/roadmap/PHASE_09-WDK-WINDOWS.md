# Phase 9 — chaîne WDK et intégration Windows

**Statut au 31 octobre 2026 : compilation WDK Debug/Release x64 et InfVerif `/w /v` réussis dans la VM ; pilote non installé et non fonctionnel.** Voir [l'état réel](../ETAT_IMPLEMENTATION.md) et [les quatre essais WDK](../../lab/evidence/phase9-wdk-runs/README.md).

## VM et médias

- `KVP-WDK-BUILD-LAB` sur KERMARIA-SRV-01 : génération 2, 4 vCPU, RAM dynamique 2–8 Gio, VHDX 100 Gio, Secure Boot et vTPM actifs, **démarrée**. Windows 11 Professionnel build 26200 et PowerShell Direct authentifié ont été vérifiés. Son adaptateur est attaché au vSwitch `Private` `vSwitch-KVP-WDK-LAB`.
- L'EWDK officiel annoncé par l'utilisateur est déjà sur SRV-01 à `C:\ISO\EWDK_ge_release_svc_prod1_26100_250904-1728.iso` (20 002 537 472 octets), attaché à la VM. Ne pas le télécharger de nouveau ni recalculer son SHA-256.
- L'ISO Windows 11 Business 25H2 générique est présente sur RDC-07 et SRV-01 avec le même nom et la même taille. La méthode de transfert et l'identité octet à octet restent inconnues ; licence et activation de la VM ne sont pas vérifiées. Aucune Golden Image CultureVap ou HOME.BZH n'a été utilisée.
- La marge instantanée de RAM et de stockage de SRV-01 est relevée, sans constituer une réservation ou une validation CPU/I/O. Ne pas modifier les VM existantes ni les réseaux de production.

## Construction et diagnostics

1. Accès invité PowerShell Direct obtenu et empreinte de chaque archive source vérifiée dans l'invité. Le droit d'utilisation commercial de Windows reste à confirmer indépendamment de la preuve technique. Ne pas créer automatiquement un compte après le refus du contrôle de sécurité. Vérifier OS/build, vSwitch, Secure Boot et vTPM avant chaque nouvelle campagne.
2. Lancer `LaunchBuildEnv.cmd` depuis l'EWDK en lecture seule, puis vérifier la procédure `SetupVSEnv` applicable à cette image. Archiver chemins et versions réelles de `cl.exe /Bv`, MSBuild, SDK, WDK, InfVerif et Inf2Cat.
3. Figer le commit source. Construire `Debug|x64`, puis `Release|x64` avec [le script de laboratoire](../../windows/driver/build-lab.ps1). Conserver commandes, codes de sortie, diagnostics et journaux bruts. Corriger les erreurs de compilation et de liaison dans les sources, puis reconstruire.
4. Valider le candidat INF avec les outils Microsoft. Enregistrer séparément la présence et l'empreinte des éventuels SYS, INF, PDB et CAT. Ne revendiquer un catalogue que s'il est réellement généré ; ne signer ou installer aucun pilote dans cette phase.
5. Vérifier callbacks, OID, TX/RX NBL, pause/restart/halt, annulation, concurrence, durée de vie PnP et IRQL. Les modèles C sans WDK ne constituent pas cette validation.

Une compilation réussie ne prouve ni la création d'une carte, ni sa signature, ni le trafic Ethernet. Les essais SCM doivent se dérouler dans un invité Windows de laboratoire autorisé, pas sur RDC-07 ou l'hôte SRV-01. Après chaque intégration, exécuter les tests disponibles et conserver des résultats exacts. L'installation d'un pilote demande une autorisation distincte et un plan de retour arrière sur des VM de test identifiées.
