# Kermaria VPN — rapport de la mission nocturne 10D/10E

**Point de situation : 4 novembre 2026, 0 h 27, heure de Paris. Échéance finale : 7 h.** Branche de laboratoire `lab/p10-realdata-trial-01` ; aucune validation de production.

## Décision

| Objectif | GO/NO-GO | Résultat réel et limite |
| --- | --- | --- |
| 10D — IPC noyau ↔ service SCM | **GO pour le périmètre IPC défini** | La sonde du service SCM installé a produit `kernel_ipc_probe: PASS` dans la VM QUAL : KVC1, KVI2/KVO2, KVB1 exclusif et refus TX/RX sans admission selon sa source historique. Le service s'est arrêté et ses paramètres temporaires ont été retirés. KVB2/KBR0 et l'admission appartiennent à l'objectif transport ci-dessous. |
| 10D — admission et TX/RX QUIC/NDIS | **NO-GO — NON PROUVÉ** | Deux builds WDK exacts DATA_TRIAL ont code MSBuild 0, sans installation. Le code et les essais locaux couvrent des préconditions et des pompes avec doublures. Aucun bail/admission authentifiés corrélés au pilote chargé, `Connected`, TX_PULL, QUIC write/read, RX_PUSH ou indication NDIS réels. |
| 10E — Ethernet Windows ↔ Windows | **NO-GO — NON TESTÉ** | Une topologie Hyper-V `Private` A–serveur et B–serveur est observée en lecture seule. A possède un pilote Scaffold et son lien Kermaria est déconnecté ; B n'a pas de service/pilote Kermaria observé. Aucune des huit étapes dans les deux sens ni trame ARP/ICMP Windows n'est démontrée. QUAL est seule sur un troisième switch. |
| 10E — stabilité, déchargement, réinstallation | **NO-GO — NON OUVERT** | Checkpoints et procédure de retour arrière inventoriés, pas de restauration testée ni de réseau fonctionnel prouvé. Pause/Restart/Halt, CLEANUP, perte QUIC, cycles SCM, déchargement et réinstallation sous Windows réel restent fermés. |

Les trois `NO-GO` restants sont des décisions de gate, pas des échecs de trafic Windows observés : ce trafic n'a pas été essayé. Aucun état `Connected` ni tunnel A/B n'est revendiqué.

## Sources et commits

Départ : `58ffeaf4e3124116ad6347cbc70cef4d80ddbcf2`, arbre propre. `main` était à `47346a8` avec trois chemins RX non suivis préexistants, préservés. Sept sous-agents ont travaillé en trois vagues dans des worktrees distincts ; l'orchestrateur a utilisé l'attente native avant d'intégrer leurs résultats.

| Lot | Commit source → intégré | Preuves |
| --- | --- | --- |
| NDIS / Pause-RX | `3fbdc1e` → `c90b721` | [Test et journaux RX/Pause](../lab/evidence/phase10-realdata-trial/overnight-ndis-20261103/README.md) ; pilote exécutable inchangé. |
| Agent / capacité KVL0 | `738ba22` → `1cd0483` | [Garde KVC1 et banc](../windows/client/preuves/overnight-quic-58ffeaf/README.md) ; code non déployé. |
| Préparation 10E | `79ce018` → `001a0e9` | [Topologie, huit étapes et retour arrière](PHASE10E_PREPARATION_20261103.md) ; [inventaire daté](../lab/evidence/phase10-realdata-trial/overnight-10e-20261103-observations.md). |
| Relevé invité 10E | `74e4abd` → `60013b7` | [Serveur observé, A/B non accessibles dans ce relevé](PHASE10E_GUEST_READONLY_20261103.md). |
| Build WDK exact | `697df6a` → `c4b0de0` | [Tentative et journaux](../lab/evidence/phase10-realdata-trial/overnight-wdk-exact-a8b78f72-01/README.md) ; DATA_TRIAL non validé. |
| Audit QUIC indépendant | `a6e72c6` → `64303c9` | [Chaîne et blocages concrets](../lab/evidence/phase10-realdata-trial/audit-quic-10d-independant-20261104.md) ; aucun nouveau trafic. |
| Reprise WDK exacte | `112705e` → `eaf7f12` | [Debug/Release MSBuild 0](../lab/evidence/phase10-realdata-trial/wdk-exact-70b1710-20261104-01/README.md), batch global inconnu, SYS non signés. |

L'orchestrateur a archivé la preuve IPC et corrigé les statuts historiques dans `70b1710`, puis le relevé invité A/B et les nouveaux résultats WDK dans `0f2ac63`. Le rapport et les preuves de ces commits sont sur la branche de laboratoire ; aucun cherry-pick n'a été fait vers `main`.

Cherry-picks sans conflit. `git diff --check 58ffeaf HEAD` avait rendu 0 après la première vague ; les journaux bruts WDK intégrés ensuite ont des espaces terminaux conservés et ne passent pas ce contrôle textuel. La garde agent efface la capacité KVL0 après erreur de renégociation et l'exige avant identité/bind/QUIC/bail. Elle ne prouve aucune pompe active.

## Exécutions et journaux

| Commande sur branche intégrée | Code | Portée |
| --- | ---: | --- |
| `dotnet run --project windows/client/preuves/overnight-quic-58ffeaf/CapabilityTests.csproj -c Release` | 0 | `PASS` pour KVL0 absent, invalide ou en erreur ; IOCTL doublés, sans SCM. |
| `dotnet build windows/client/Kermaria.Agent/Kermaria.Agent.csproj -c Release --no-restore` | 0 | Zéro avertissement, zéro erreur ; compilation locale. |
| `sh windows/driver/tests/adversarial_rx_workitem_test.sh` sous WSL | 0 | ASan/UBSan, indication RX bloquée en doublure ; aucun callback NDIS Windows réel. |
| `git diff --check 58ffeaf HEAD` | 0 | Forme du diff. |

Les journaux du lot NDIS donnent aussi codes 0 pour `trial_pause_link_test.py` et `trial_pause_late_send_review.py`, sous ordonnanceurs fictifs. Le lot agent rapporte sa suite cliente Release code 0. Ces résultats ne remplacent aucune preuve native. Une tentative WDK sur `a8b78f7` a réussi les variantes standard/candidat et InfVerif, mais **DATA_TRIAL Debug a échoué avec code -1 et Release n'a pas de code retour archivé** : aucun build DATA_TRIAL exact nouveau n'est validé. Aucun pilote nouveau n'a été signé, chargé ou installé. Le build historique du SYS chargé est celui de `572a00b`, dont les sources pilote exécutables sont inchangées selon le diff Git, sans preuve d'identité binaire reconstruite. La DLL Release locale du lot agent, SHA-256 `1BD83282ED86B6189723484F1ABF642E8C53209E329D676E7838F564EFF2EBB8`, n'est pas celle installée historiquement.

L'archive Windows `58ffeaf` a été relue localement : SHA-256 `75232F149D5A9D820150660A3A04B062E1472AB7974EA1876A3B427FA727C1DD`, conforme à l'objectif et au manifeste. Elle ne contient pas `1cd0483` et n'a pas été déployée. Les derniers détails invités historiques sont dans le [jalon SCM](../lab/evidence/phase10-realdata-trial/phase10d-scm-installed-20261103.md).

À 23 h 47, une **nouvelle publication locale** de l'agent a réussi sur le commit exact `40a394a` : `dotnet publish` Release `win-x64` autonome code 0, 192 fichiers, `msquic.dll` avec signature `Valid`. L'archive hors Git `%LOCALAPPDATA%\KermariaVPN\BuildRuns\p10d-release-40a394a-20261103\KermariaVpnLabAgent-40a394a-win-x64.zip` a pour SHA-256 `299F48976BAFFE4E50DF19ED305840707D38F6BB0C2B724110637AA930F3EBFF` ; la DLL `7FE702A88FDA410CC3A53F8F4CF110121F980E057A2B5BEE637AB8D48AB53679` et l'EXE `B38462487DF30B0F9BB39F43718B37685AB879CCF9CF1A884F34EF314CCE3520`. Journal de build et `package-manifest.json` sont dans ce même dossier. Ce paquet n'est **ni déployé, ni signé pour distribution, ni validé en SCM** ; le service invité conserve les anciens hashes ci-dessous.

À 23 h 36, le prévol hôte de `KERMARIA-SRV-01.home.bzh` a confirmé `KVP-P10-NDIS-QUAL-01`, VMId `40900de7-8bf6-434e-8575-e626c52ecd14`, `Running`, sur `vSwitch-KVP-P10-NDIS-QUAL-01` `Private`, avec checkpoints `1bcf5bff-ea95-4f17-abc1-43a8a4f21bfd` et `98d4b46b-fb5d-4948-bdda-61e771fd8de9`. Un premier PowerShell Direct en lecture seule a renvoyé `OpenError: Les informations d'identification ne sont pas valides.` La commande globale avait rendu 0 à cause d'une erreur distante non bloquante : **aucune preuve invitée** n'en résultait.

Après indication par l'utilisateur du bon fichier d'identification DPAPI local, le prévol invité en lecture seule a réussi à **23 h 44–45**. Il confirme le service `Stopped`, `Manual`, `LocalSystem`, SID type 1 ; le pilote `KermariaVpnLab` `Running`, SYS DATA_TRIAL SHA-256 `178BFB042BEDAF3BC8A8947DDFAC767A264BE54FAB8B73A68FB0E4CC683C5D7E` ; PnP Kermaria `OK` ; `Ethernet 2` `Disconnected`. Les SHA-256 de l'EXE et de la DLL installés sont respectivement `F56F4E17D66D7CCFE6A60DDAEC993B56869DA5DF56020749D0DB86B6022EAFE9` et `D8FF31FDEB6E220BCD8D064E0CFEC12942950D94DBC9FA0372CB7BE8C9764575`. Aucun événement `kernel_ipc_probe` dans Application ni incident System filtré Kermaria/bugcheck sur les huit dernières heures n'a été trouvé par cette lecture ; cela ne prouve pas l'absence de tout incident. Aucun service ni pilote n'a été démarré, arrêté, installé ou modifié.

**Nouvelle preuve native à 00:02:17 le 4 novembre :** après instruction explicite de l'utilisateur de relancer la validation, le service SCM installé a exécuté sa sonde `LAB_ONLY`. Les événements Application bruts 248–250 contiennent démarrage, `kernel_ipc_probe: PASS luid=1689399699963904 generation=15554632081727492963 mac=C66DDDFE5AFB exclusive=True data=Denied`, puis arrêt. La [preuve et ses limites](../lab/evidence/phase10-realdata-trial/overnight-ipc-scm-20261104/README.md) relient ces événements aux hashes du SYS et de l'agent, à la source historique de la sonde et à l'état final `Stopped`/`Disconnected` avec valeur `Environment` temporaire supprimée. `Start-Service` a lui-même signalé « Impossible de démarrer le service » car le service a terminé très vite ; ce code n'est pas masqué, et l'événement `PASS` n'est pas extrapolé au datapath. Aucun transfert d'archive ni tâche planifiée lors de cet essai.

Une recherche supplémentaire à 00:29 dans le journal System, fournisseur `Service Control Manager`, fenêtre 00:01:30–00:04:30, a retourné code 1 avec « Aucun événement correspondant ». Elle n'ajoute donc **aucune corroboration SCM indépendante** de l'événement de l'agent. L'attribution au service reste fondée sur sa configuration `LocalSystem`/SID et sur le lancement direct observé ; les IRP et le jeton du processus éphémère ne sont pas tracés individuellement.

Le [relevé 10E invité initial](PHASE10E_GUEST_READONLY_20261103.md) confirme en lecture seule les deux interfaces du serveur de laboratoire `198.18.10.1/24` et `198.18.20.1/24`, forwarding IPv4/IPv6 déclaré désactivé, aucun objet NAT retourné. Les lectures de A et B avaient échoué « Classe non valide ». Une [nouvelle lecture ciblée A/B](../lab/evidence/phase10-realdata-trial/overnight-guest-ab-20261104.md) a réussi à 00:19 : `Get-NetNat` est précisément la commande qui échoue avec ce message dans les deux invités. A a `198.18.10.2/24`, un pilote **Scaffold** chargé, un service SCM arrêté et un adaptateur Kermaria déconnecté ; B a `198.18.20.2/24` mais aucun service/pilote Kermaria observé. Les routes retournées sont connectées/loopback/multicast, sans route par défaut ; le forwarding est déclaré désactivé. L'absence de NAT, de pont ou de chemin direct n'est pas prouvée.

Un [relevé binaire A/QUAL](../lab/evidence/phase10-realdata-trial/overnight-binaries-a-qual-20261104.md) à 00:24–25 confirme les hashes installés : A conserve le SYS candidat Scaffold `56B313190F9561253DC60EEB8C53F3B73A11E0B2757147E23D5A7CAAA42ED49F` et l'EXE de la campagne IPC historique ; QUAL conserve le SYS DATA_TRIAL `178BFB042BEDAF3BC8A8947DDFAC767A264BE54FAB8B73A68FB0E4CC683C5D7E` et l'agent de l'essai SCM récent. Les deux services sont arrêtés, les pilotes `Running`, et aucun événement System critique n'est retourné sur les deux heures filtrées. Ce relevé ne qualifie pas les transitions NDIS.

Sur le [serveur de laboratoire à 00:26](../lab/evidence/phase10-realdata-trial/overnight-server-readiness-20261104.md), aucun listener n'a été retourné aux ports connus de l'ancienne campagne (UDP 4433, TCP 18080), ni processus au nom contenant `kvp`/`kermaria`. Ces filtres ne prouvent pas l'absence de tout serveur possible, mais confirment que la campagne connue n'est pas active. Un nouvel ensemble cohérent serveur/PKI/politique/CRL et un chemin de contrôle autorisé seraient nécessaires avant tout test d'admission.

Le [relevé hôte et invité QUAL de 00:28](../lab/evidence/phase10-realdata-trial/overnight-qual-control-path-20261104.md) confirme une seule carte de QUAL sur son switch privé, les deux cartes du serveur sur TEST et B, et uniquement des routes IPv4 connectées/loopback/multicast dans QUAL, sans route par défaut ni route vers `198.18.10.1` ou `198.18.20.1`. Aucun paquet n'a été tenté. Ce relevé étaye le blocage de chemin de contrôle dans la topologie actuelle, sans prétendre exclure tout mécanisme caché.

Le [relevé Hyper-V de 00:31](../lab/evidence/phase10-realdata-trial/overnight-vm-rollback-inventory-20261104.md) fige Secure Boot, les disques actifs et les checkpoints des VM A/B/QUAL. A et QUAL ont Secure Boot `Off`, B `On` ; le plus récent checkpoint de A/B date du 1er novembre, celui de QUAL du 3 novembre avant la sonde. Aucun retour arrière n'a été testé sur une copie. Ces points ne restaureraient pas l'état courant sans perte potentielle des changements postérieurs. Les essais 10E destructifs restent donc fermés.

La [reprise WDK sur la source exacte `70b1710`](../lab/evidence/phase10-realdata-trial/wdk-exact-70b1710-20261104-01/README.md) a produit deux `KermariaVpnLabDataTrial.sys` : Debug SHA-256 `3A5A404A9B44381D49C46C9FC7C66CCB21F8E2FECD53256AEF7E6A4C8FD16CD0`, Release `99BA3F191D22E902A649D56FBB47F3EB6626CA6337A6B91FEC60513BCC97E267`. Setup et MSBuild Debug/Release ont chacun code natif 0, zéro avertissement/erreur ; les 332 fichiers source extraits correspondent à l'archive figée. Le collecteur initial a été interrompu alors qu'il attendait après le batch : **code global inconnu**. Aucun INF/CAT n'a été généré, les SYS sont `NotSigned` et restent dans la VM WDK. Ils ne remplacent pas le SYS chargé dans QUAL. L'[audit QUIC](../lab/evidence/phase10-realdata-trial/audit-quic-10d-independant-20261104.md) explicite les gardes et les blocages de topologie, provenance, PKI et déploiement.

## Gates de reprise

1. IPC limité KVC1/KVO2/KVB1 désormais prouvé sur la VM QUAL et le binaire historique. Conserver les événements, hashes et l'exception de `Start-Service`. Le prochain jalon est la preuve native KVB2/KBR0, bail, présences, KVL0 et données, avec un agent exact et une topologie de transport appropriée ; ne pas déduire ces propriétés de la sonde KVB1.
2. Vérifier versions et hashes exacts, reconstruire et qualifier la source DATA_TRIAL finale avec WDK ; établir la durée de vie NDIS réelle Pause/RX/Halt. Les doublures ne suffisent pas.
3. Démontrer KVB2/KBR0, bail, présences, KVL0, `Connected` fondé et les [huit étapes de données](PHASE10E_PREPARATION_20261103.md) dans les deux sens, corrélées et corroborées indépendamment.
4. Avant tout essai destructif, prouver le réseau, l'isolement des invités et tester un retour arrière sur copie ou VM jetable équivalente. Les checkpoints existants ne prouvent pas la restauration de l'état actuel.

Aucun changement de production HOME.BZH, SoftEther, SRV-24/25, VLAN ou vSwitch ; aucun nouveau checkpoint, reboot, secret exporté, suppression de pilote ni test 10E destructif à ce point de situation.
