# Kermaria VPN — reprise des phases 9 et 10 sur Windows 11

## Laboratoire de construction

`KVP-WDK-BUILD-LAB` sur KERMARIA-SRV-01 est la seule VM autorisée pour la **construction WDK**. Windows 11 Professionnel 25H2, index 5 de l'ISO générique locale, a été appliqué au VHDX par DISM ; le chargeur UEFI BCDBoot et la partition EFI ont été vérifiés, puis le VHDX démonté avant démarrage. La VM dispose de 4 vCPU, de 2 à 8 Gio de RAM dynamique, d'un VHDX de 100 Gio, de Secure Boot et d'un vTPM. Elle est démarrée sur `vSwitch-KVP-WDK-LAB` de type `Private`, sans accès au LAN HOME.BZH ni à Internet.

Les ISO Windows 11 et EWDK 26100 sont déjà attachées. EWDK : `C:\ISO\EWDK_ge_release_svc_prod1_26100_250904-1728.iso` sur SRV-01. Ne rien télécharger et ne recalculer l'empreinte d'aucune ISO. La licence et l'activation Windows 11 ne sont pas vérifiées ; aucun droit commercial n'est présumé. Ne jamais utiliser de Golden Image CultureVap ou HOME.BZH.

**Observation du 31 octobre 2026 :** la [première capture](../../lab/evidence/phase9-wdk-build/README.md) affichait l'OOBE à la sélection du pays ; la suivante montre le bureau Windows et un profil Administrateur ouvert. L'OOBE n'est plus à l'écran. VMConnect avertit qu'une autre session serait déconnectée ; aucune prise de contrôle n'a été confirmée. La création automatisée d'un compte local a déjà été refusée par un contrôle de sécurité et ne doit pas être contournée. Un accès d'exécution invité authentifié reste nécessaire au build.

## Phase 9 — priorité WDK réel

Après accès autorisé à l'invité, vérifier l'archive des sources déjà déposée par `Copy-VMFile`, puis utiliser `LaunchBuildEnv.cmd` depuis l'EWDK déjà présent ; relever les versions réelles de `cl.exe /Bv`, MSBuild, SDK, WDK et InfVerif. Compiler le miniport en `Debug|x64`, puis `Release|x64`, archiver les diagnostics et corriger les erreurs effectivement observées. Valider le vrai INF avec InfVerif et décrire séparément les éventuels SYS, INF, PDB et CAT. Ne pas assimiler une compilation à une carte opérationnelle ou à une autorisation d'installation.

Les travaux indépendants couvrent le service SCM et l'IPC en laboratoire, WPF, l'administration Web, les politiques signées et les tests. Aucun test de processus ne doit être présenté comme un essai SCM. Préserver RBAC, isolation organisation/hub/session et refus des états VPN fictifs.

## Phase 10 — préparation sans installation

Préparer deux VM Windows de test distinctes de la VM WDK, sur deux segments de contrôle privés séparés, sans chemin direct entre clients ; vérifier droits Windows, capacité hôte et place du serveur de test avant création. Définir le paquet, la voie de signature, les identifiants exacts et le retour arrière. **L'installation du pilote requiert une autorisation explicite distincte**, après présentation des deux cibles et du plan de retrait. Secure Boot, HVCI et vTPM restent actifs.

Après cette autorisation seulement : vérifier les cartes dans `Get-NetAdapter`, GUID/MAC uniques, ARP réel de la pile Windows, ping 3/3 dans chaque sens, TCP/UDP via QUIC Streams et le Virtual Hub L2, refus inter-organisations et désinstallation propre. Aucun pilote sur RDC-07 ou l'hôte SRV-01 ; aucun changement de SRV-24/25, SoftEther, UCG-Fiber, GPO ou VLAN de production. Conserver les tests Rust, .NET, Web et C, les preuves et des commits cohérents.
