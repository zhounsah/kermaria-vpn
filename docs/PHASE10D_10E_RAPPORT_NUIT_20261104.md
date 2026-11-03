# Kermaria VPN — rapport de la mission nocturne 10D/10E

**Point de situation : 3 novembre 2026, 23 h 49, heure de Paris. Échéance finale : 4 novembre, 7 h.** Branche de laboratoire `lab/p10-realdata-trial-01` ; aucune validation de production.

## Décision

| Objectif | GO/NO-GO | Résultat réel et limite |
| --- | --- | --- |
| 10D — IPC noyau ↔ service SCM | **NO-GO — BLOQUÉ** | Le service est actuellement `Stopped` sous `LocalSystem`, SID `unrestricted`, mais aucun résultat positif KVC1/KVO2/KVB1 ou KVB2/KBR0 sous ce jeton sur la VM QUAL. L'autotest automatique a été refusé par le contrôle de l'outil. L'accès invité en lecture seule fonctionne après sélection du bon fichier local d'identification. |
| 10D — admission et TX/RX QUIC/NDIS | **NO-GO — NON PROUVÉ** | Le code et les essais locaux couvrent des préconditions et des pompes avec doublures. Aucun bail/admission authentifiés corrélés au pilote chargé, `Connected`, TX_PULL, QUIC write/read, RX_PUSH ou indication NDIS réels. |
| 10E — Ethernet Windows ↔ Windows | **NO-GO — NON TESTÉ** | Une topologie Hyper-V `Private` A–serveur et B–serveur est observée en lecture seule. Aucune des huit étapes dans les deux sens, absence de route directe dans les invités ou trames ARP/ICMP Windows n'est démontrée. La VM QUAL est seule sur un troisième switch. |
| 10E — stabilité, déchargement, réinstallation | **NO-GO — NON OUVERT** | Checkpoints et procédure de retour arrière inventoriés, pas de restauration testée ni de réseau fonctionnel prouvé. Pause/Restart/Halt, CLEANUP, perte QUIC, cycles SCM, déchargement et réinstallation sous Windows réel restent fermés. |

`NO-GO` est une décision de gate, pas un échec de trafic Windows observé : ce trafic n'a pas été essayé. Aucun état `Connected` ni tunnel A/B n'est revendiqué.

## Sources et commits

Départ : `58ffeaf4e3124116ad6347cbc70cef4d80ddbcf2`, arbre propre. `main` était à `47346a8` avec trois chemins RX non suivis préexistants, préservés. Trois sous-agents ont travaillé dans des worktrees distincts ; l'orchestrateur a utilisé l'attente native avant d'intégrer leurs résultats.

| Lot | Commit source → intégré | Preuves |
| --- | --- | --- |
| NDIS / Pause-RX | `3fbdc1e` → `c90b721` | [Test et journaux RX/Pause](../lab/evidence/phase10-realdata-trial/overnight-ndis-20261103/README.md) ; pilote exécutable inchangé. |
| Agent / capacité KVL0 | `738ba22` → `1cd0483` | [Garde KVC1 et banc](../windows/client/preuves/overnight-quic-58ffeaf/README.md) ; code non déployé. |
| Préparation 10E | `79ce018` → `001a0e9` | [Topologie, huit étapes et retour arrière](PHASE10E_PREPARATION_20261103.md) ; [inventaire daté](../lab/evidence/phase10-realdata-trial/overnight-10e-20261103-observations.md). |

Cherry-picks sans conflit ; `git diff --check 58ffeaf HEAD` code 0. La garde agent efface la capacité KVL0 après erreur de renégociation et l'exige avant identité/bind/QUIC/bail. Elle ne prouve aucune pompe active.

## Exécutions et journaux

| Commande sur branche intégrée | Code | Portée |
| --- | ---: | --- |
| `dotnet run --project windows/client/preuves/overnight-quic-58ffeaf/CapabilityTests.csproj -c Release` | 0 | `PASS` pour KVL0 absent, invalide ou en erreur ; IOCTL doublés, sans SCM. |
| `dotnet build windows/client/Kermaria.Agent/Kermaria.Agent.csproj -c Release --no-restore` | 0 | Zéro avertissement, zéro erreur ; compilation locale. |
| `sh windows/driver/tests/adversarial_rx_workitem_test.sh` sous WSL | 0 | ASan/UBSan, indication RX bloquée en doublure ; aucun callback NDIS Windows réel. |
| `git diff --check 58ffeaf HEAD` | 0 | Forme du diff. |

Les journaux du lot NDIS donnent aussi codes 0 pour `trial_pause_link_test.py` et `trial_pause_late_send_review.py`, sous ordonnanceurs fictifs. Le lot agent rapporte sa suite cliente Release code 0. Ces résultats ne remplacent aucune preuve native. Aucun build WDK exact du nouvel état, signature, chargement ni installation de pilote. Le build historique du SYS chargé est celui de `572a00b`. La DLL Release locale du lot agent, SHA-256 `1BD83282ED86B6189723484F1ABF642E8C53209E329D676E7838F564EFF2EBB8`, n'est pas celle installée historiquement.

L'archive Windows `58ffeaf` a été relue localement : SHA-256 `75232F149D5A9D820150660A3A04B062E1472AB7974EA1876A3B427FA727C1DD`, conforme à l'objectif et au manifeste. Elle ne contient pas `1cd0483` et n'a pas été déployée. Les derniers détails invités historiques sont dans le [jalon SCM](../lab/evidence/phase10-realdata-trial/phase10d-scm-installed-20261103.md).

À 23 h 47, une **nouvelle publication locale** de l'agent a réussi sur le commit exact `40a394a` : `dotnet publish` Release `win-x64` autonome code 0, 192 fichiers, `msquic.dll` avec signature `Valid`. L'archive hors Git `%LOCALAPPDATA%\KermariaVPN\BuildRuns\p10d-release-40a394a-20261103\KermariaVpnLabAgent-40a394a-win-x64.zip` a pour SHA-256 `299F48976BAFFE4E50DF19ED305840707D38F6BB0C2B724110637AA930F3EBFF` ; la DLL `7FE702A88FDA410CC3A53F8F4CF110121F980E057A2B5BEE637AB8D48AB53679` et l'EXE `B38462487DF30B0F9BB39F43718B37685AB879CCF9CF1A884F34EF314CCE3520`. Journal de build et `package-manifest.json` sont dans ce même dossier. Ce paquet n'est **ni déployé, ni signé pour distribution, ni validé en SCM** ; le service invité conserve les anciens hashes ci-dessous.

À 23 h 36, le prévol hôte de `KERMARIA-SRV-01.home.bzh` a confirmé `KVP-P10-NDIS-QUAL-01`, VMId `40900de7-8bf6-434e-8575-e626c52ecd14`, `Running`, sur `vSwitch-KVP-P10-NDIS-QUAL-01` `Private`, avec checkpoints `1bcf5bff-ea95-4f17-abc1-43a8a4f21bfd` et `98d4b46b-fb5d-4948-bdda-61e771fd8de9`. Un premier PowerShell Direct en lecture seule a renvoyé `OpenError: Les informations d'identification ne sont pas valides.` La commande globale avait rendu 0 à cause d'une erreur distante non bloquante : **aucune preuve invitée** n'en résultait.

Après indication par l'utilisateur du bon fichier d'identification DPAPI local, le prévol invité en lecture seule a réussi à **23 h 44–45**. Il confirme le service `Stopped`, `Manual`, `LocalSystem`, SID type 1 ; le pilote `KermariaVpnLab` `Running`, SYS DATA_TRIAL SHA-256 `178BFB042BEDAF3BC8A8947DDFAC767A264BE54FAB8B73A68FB0E4CC683C5D7E` ; PnP Kermaria `OK` ; `Ethernet 2` `Disconnected`. Les SHA-256 de l'EXE et de la DLL installés sont respectivement `F56F4E17D66D7CCFE6A60DDAEC993B56869DA5DF56020749D0DB86B6022EAFE9` et `D8FF31FDEB6E220BCD8D064E0CFEC12942950D94DBC9FA0372CB7BE8C9764575`. Aucun événement `kernel_ipc_probe` dans Application ni incident System filtré Kermaria/bugcheck sur les huit dernières heures n'a été trouvé par cette lecture ; cela ne prouve pas l'absence de tout incident. Aucun service ni pilote n'a été démarré, arrêté, installé ou modifié.

## Gates de reprise

1. Résoudre par voie administrative autorisée l'accès invité et le refus de l'autotest IPC automatique. Ne pas relancer, reformuler ni déporter le test refusé en contournement. Il faut les journaux SCM/Application, identité SID et codes IOCTL natifs.
2. Vérifier versions et hashes exacts, reconstruire et qualifier la source DATA_TRIAL finale avec WDK ; établir la durée de vie NDIS réelle Pause/RX/Halt. Les doublures ne suffisent pas.
3. Démontrer KVB2/KBR0, bail, présences, KVL0, `Connected` fondé et les [huit étapes de données](PHASE10E_PREPARATION_20261103.md) dans les deux sens, corrélées et corroborées indépendamment.
4. Avant tout essai destructif, prouver le réseau, l'isolement des invités et tester un retour arrière sur copie ou VM jetable équivalente. Les checkpoints existants ne prouvent pas la restauration de l'état actuel.

Aucun changement de production HOME.BZH, SoftEther, SRV-24/25, VLAN ou vSwitch ; aucun nouveau checkpoint, reboot, secret exporté, suppression de pilote ni test 10E destructif à ce point de situation.
