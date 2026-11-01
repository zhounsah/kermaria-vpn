# Phase 10 — topologie et recette Windows `LAB_ONLY`

**État : préparation, sans installation de pilote ni essai réseau Windows.** La preuve Linux L2/L3 ne démontre pas le fonctionnement d'une carte Windows. Les VM, adresses, UUID, contrôles de signature et captures ci-dessous doivent être renseignés avec les valeurs observées avant l'essai.

## Relevé de capacité et cibles au 1er novembre 2026

À 02:14 CET, une interrogation Hyper-V en lecture seule de `KERMARIA-SRV-01` a trouvé la VM de construction `KVP-WDK-BUILD-LAB`, UUID `e44d8b9f-0649-47e4-be63-065f9a761631`, **démarrée**, génération 2, quatre processeurs virtuels et mémoire dynamique : démarrage 4 Gio, 2,43 Gio attribués à cet instant. Secure Boot est `On` et le vTPM activé. Son unique carte est raccordée à `vSwitch-KVP-WDK-LAB`, seul vSwitch `Private` observé, UUID `8c53a89c-a54b-46b4-98dd-39526df750fb`. Aucun checkpoint de cette VM n'a été retourné. Son VHDX dynamique `D:\VMs\KVP-WDK-BUILD-LAB\KVP-WDK-BUILD-LAB.vhdx` a une capacité logique de 100 Gio et occupe 17,19 Gio. Elle est réservée à la compilation.

Au même instant, l'hôte présente 96 processeurs logiques, 31 VM en cours, environ 98,24 Gio de mémoire disponible et 481,68 Gio libres sur `D:`. Il s'agit d'une mesure ponctuelle, sans réservation ni mesure de charge CPU ou I/O : elle ne démontre pas que les futures VM et leur serveur peuvent être hébergés durablement. L'inventaire des noms `KVP-*` ne retourne que la VM de construction ; il ne démontre pas qu'aucune VM portant un autre nom pourrait être une cible. Deux cibles de recette **ne sont pas désignées** et leurs UUID, licences, images, ressources, checkpoints et serveur restent à déterminer. L'état HVCI de l'invité de construction et les licences ne sont pas vérifiés par ce relevé.

La création ou le démarrage des VM de recette nécessite l'autorisation préalable explicite de l'utilisateur. Une fois ces éléments connus, relever les identités exactes avant l'autorisation distincte d'installation du pilote. Ne pas déduire une autorisation de ces seuls relevés.

## Topologie requise

Une preuve de tunnel exige trois rôles logiques : Windows A, serveur Kermaria et Windows B. Les deux clients ne doivent partager **aucun chemin Ethernet ou IP direct**. Les placer tous les deux sur le même vSwitch Private rendrait le ping ambigu : le commutateur Hyper-V pourrait acheminer les trames sans Kermaria.

Préparer deux segments de contrôle Private distincts, un pour A↔serveur et un pour B↔serveur, et un serveur de laboratoire relié aux deux segments. Les interfaces de contrôle servent uniquement à joindre les endpoints QUIC. Les adaptateurs Ethernet virtuels Kermaria portent seuls les adresses du réseau VPN de test. Aucune interface de ces segments ne rejoint un VLAN physique, un vSwitch externe, HOME.BZH ou SoftEther. Les noms, plages IP, règles pare-feu et attaches Hyper-V restent **à définir et vérifier** après contrôle de capacité de SRV-01 et des droits Windows. Ne pas utiliser la VM de construction pour installer le pilote.

Avant le premier paquet, vérifier et archiver : inventaire de chaque VM avec UUID et carte par vSwitch, `Get-VMSwitch` avec type `Private`, tables de routes et d'ARP initiales, absence de route ou de bridge entre les deux segments clients, versions Windows, Secure Boot, HVCI et état des autres adaptateurs. Un ping direct entre les adresses de contrôle A et B doit échouer ; vérifier la cause par la topologie et les routes, pas par le seul résultat du ping. Aucun bridge physique n'est activé.

## Gates de qualification

1. **Build** — conserver commande, versions `cl`, MSBuild, SDK/WDK, journaux Debug/Release, diagnostics corrigés, sorties SYS/INF/PDB et résultat `InfVerif`. Un CAT n'est revendiqué que s'il est effectivement produit. Un build réussi n'établit ni l'initialisation NDIS ni la charge du pilote.
2. **Paquet et signature** — reconstruire la révision finale ; pour Windows 11 Desktop, l'attestation Microsoft constitue une voie de test sans certification HLK. Pour un pilote de périphérique Windows Server 2025, Microsoft indique qu'il faut les tests HLK applicables et une signature Dashboard. Confirmer l'admissibilité et la signature selon les builds cibles ; vérifier le CAT retourné et ses membres, puis l'acceptation effective avec Secure Boot et HVCI conservés. Voir les [options Microsoft](https://learn.microsoft.com/en-us/windows-hardware/drivers/dashboard/driver-signing-offerings) et le [contrat du paquet](../windows/driver/package/README.md).
3. **Autorisation distincte** — présenter à l'utilisateur les UUID des deux VM de test, les chemins et identifiants exacts du paquet, l'inventaire initial et le plan de retour arrière ci-dessous. Attendre son accord explicite pour **l'installation du pilote** ; l'accord de développement ou de compilation ne vaut pas installation.
4. **Fonctionnement local** — relever deux instances indépendantes par VM : InstanceId PnP, GUID `InterfaceGuid`, MAC, MTU, état `Get-NetAdapter`, démarrage/arrêt et persistance après redémarrage. Vérifier le retrait d'une seule instance sans toucher aux autres adaptateurs.
5. **Chemin de données** — lier TX/RX NBL à une instance autorisée du service, puis à QUIC Streams, à l'admission mTLS et à la politique Ed25519 v2 du serveur. Contrôler organisation, hub, port, MAC, VLAN, ACL, expiration, révocation et révision monotone côté serveur. Les compteurs de chaque frontière doivent distinguer accepté, rejeté, file pleine et déconnexion sans journaliser les trames ni secrets.
6. **Preuve OS** — capturer ARP Windows et QUIC sur les interfaces appropriées ; obtenir `ping -n 3` A→B et B→A avec 3/3 réponses, puis TCP et UDP bidirectionnels. Mesurer RTT, débit et pertes en laboratoire. Refuser une identité d'autre organisation et répéter après déconnexion/reconnexion et arrêt brutal du service. Une trame injectée par un test logiciel n'est pas un ping de la pile Windows.

## Dossier d'artefacts à constituer

La [commande EWDK préparée](roadmap/PHASE09-COMMANDES-EWDK-26100.md) doit produire un `summary.json` et des journaux de chaque étape. Les noms ci-dessous sont des **sorties attendues**, pas des fichiers déjà obtenus dans la VM.

| Élément | Preuve à contrôler avant tout paquet de test |
|---|---|
| Source | Commit, empreinte de l'archive vérifiée **dans l'invité**, chemin du projet et nombre de fichiers. L'archive existante ne contient pas `.git`. |
| Chaîne WDK | `setup-build-env.log`, `setup-vs.log`, chemin de `cl.exe`, `cl /Bv`, version MSBuild, `WindowsSdkDir` et codes de sortie. |
| Build Debug et Release x64 | `Debug.log`, `Release.log`, binlogs, codes de sortie, éventuels SYS/PDB avec chemins, tailles et SHA-256. Une erreur dans un mode n'est pas masquée par le succès de l'autre. |
| INF candidat | Copie `.inf` de l'INX, `InfVerif /w /v`, code de sortie et diagnostics. Corriger l'INF selon ces diagnostics, puis répéter ; ne pas confondre simple copie et validation. |
| CAT et signature | **Non générés par le script phase 9.** Construire un dossier INF+SYS cohérent, choisir la cible exacte d'Inf2Cat, obtenir le CAT, puis vérifier sa signature et son acceptation sur les VM de test avec Secure Boot et HVCI actifs. |

Le [dernier essai WDK 10B](../lab/evidence/phase10b-wdk/README.md) a produit deux SYS et deux PDB de pilote, et `InfVerif /w /v` valide le candidat INF. Sur le SYS Release de **ce même build**, [Inf2Cat](../lab/evidence/phase10b-packaging/inf2cat-dff4732/summary.json) a réussi pour `10_GE_X64,Server2025_X64` et généré un CAT **non signé**. Ces fichiers restent dans la VM de construction ; aucun paquet installable sous Secure Boot/HVCI n'est prouvé. Le candidat INX nomme `KermariaVpnLabScaffold.sys`, comme les SYS obtenus ; revérifier cette cohérence après tout changement de source. Le script [d'inspection en lecture seule](../lab/evidence/phase10-prep/inspecter-paquet-lab.ps1) peut inventorier des fichiers explicites, mais son résultat Authenticode ne prouve ni politique de chargement noyau ni acceptation Windows. Aucun installateur, `pnputil`, `devcon` ou chargement de pilote n'est autorisé par cette préparation. La [voie MAC privée PnP](../lab/evidence/phase10-prep/IDENTITE-10B.md) compile, mais sa persistance et son unicité entre VM/clones restent non prouvées.

## Retour arrière à préparer avant autorisation

Créer un checkpoint cohérent de **chaque VM de test nommée**, puis relever UUID, disque, interfaces et état réseau de départ. Après l'essai, arrêter le service Kermaria dans les seules VM de test ; retirer uniquement les instances dont les PnP InstanceId et InterfaceGuid ont été enregistrés ; retirer le seul paquet dont le PublishedName et l'empreinte du catalogue correspondent au journal de pose. Comparer l'inventaire des autres adaptateurs avant/après. En cas d'échec du retrait ou de démarrage, restaurer les checkpoints des VM de test concernées et vérifier leur connectivité de contrôle isolée. La commande exacte de retrait dépendra du paquet réellement généré et des identifiants observés ; elle ne doit pas être devinée par nom partiel.

Le dossier à présenter doit contenir, pour **chaque** VM A et B : UUID, hôte, chemins des VHDX et absence de partage, UUID et nom du checkpoint cohérent, cartes et rattachements initiaux, état des protections, puis InstanceId, InterfaceGuid, PublishedName et SHA-256 du CAT réellement posé. Associer à chaque entrée la commande de retrait ou restauration propre à l'objet identifié et le contrôle attendu après retour arrière. Ces valeurs et commandes ne peuvent pas encore être établies pour des VM et un paquet qui ne sont pas désignés ; le plan est donc préparatoire, pas un rollback exact exécutable. Ne restaurer ni supprimer la VM de construction.

La VM de construction, RDC-07, l'hôte SRV-01 et les VM existantes ne sont **jamais** des cibles d'installation. La haute disponibilité physique, les bridges VLAN, IKEv2 et la qualification Windows Server 2025 restent des campagnes séparées.
