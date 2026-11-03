# Phase 10D — résultats au 3 novembre 2026

## Décision

**10D non terminée.** Le pilote DATA_TRIAL est chargé dans la VM de qualification et son identité binaire a été contrôlée, mais aucun service `KermariaVpnLabAgent` n'y est installé. Aucun parcours réel NDIS → service → QUIC → service → NDIS, aucune trame TX de la pile Windows et aucune indication RX observée par Windows ne sont prouvés. L'état `Connected` reste absent. Les essais locaux à doublures et la recette QUIC synthétique antérieure ne satisfont pas le critère de clôture.

## Reprise orchestrée du 3 novembre, 19:09 UTC

Le [prévol actuel en lecture seule](../lab/evidence/phase10-realdata-trial/phase10d-orchestrator-readonly-20261103.json) confirme que la VM et son commutateur `Private` sont toujours ceux de qualification, avec les deux checkpoints préexistants. Le SYS `572a00b` est encore `Running` et identique par SHA-256 ; `Ethernet 2` est `Disconnected` et le service SCM reste absent. Depuis l'essai décrit plus bas, la copie **signée** de `service-lab.ps1` présente dans la VM a l'empreinte `22D8D9E440A33AB274309A24F74A63979F6222A2CC0B79706BCF71FA902C6324`, une signature `Valid` et la politique locale observée `AllSigned`. Les certificats publics racine et éditeur attendus sont présents. Cette modification de l'état du laboratoire a été constatée, pas réalisée par cette reprise.

Le dossier de reprise `PHASE10D_CODEX_SOUS_AGENTS_20261103.md` signale un **refus du contrôle de sécurité de l'outil ChatGPT lors du transfert automatique de l'archive du service corrigé**. Cette action n'a pas été retentée. Le vieux paquet qui reste dans `C:\KVP-LAB\Service-Phase10D\` ne contient pas les correctifs de source récents ; il n'a pas été installé. La signature et la politique Windows sont maintenant vérifiées en lecture seule, sans essai d'exécution du script signé ; elles ne règlent pas le refus de transfert. Les sections historiques ci-dessous décrivent l'essai antérieur à `AllSigned`.

### Sous-agents A, B et C : code intégré

Trois worktrees indépendants issus de `b6e3ed4` ont été utilisés en parallèle. Leurs périmètres de fichiers étaient distincts ; leurs commits ont été revus puis appliqués sur `lab/p10-realdata-trial-01` :

| Lot | Source du sous-agent → commit intégré | Résultat |
| --- | --- | --- |
| A, service/SCM | `6af87e9` → `f0e1cc4` | `service-lab.ps1` vérifie `ServiceSidType=1` (`unrestricted`) après configuration et avant tout démarrage ; test de registre/SCM simulés. [Preuves A](../windows/client/preuves/phase10d-agent-a-20261103/README.md). |
| B, pilote/IPC | `5809332`, `2d7fd71` → `55d520f`, `b51e25c` | Diagnostic local SID Windows/source ; ancien banc RX corrigé pour exiger le refus d'un worker périmé après Pause/Restart, puis la libération du stage et du claim. **Aucune source exécutable du pilote changée.** [Preuves B](../lab/evidence/phase10-realdata-trial/phase10d-agent-b-20261103/README.md). |
| C, QUIC/admission | `ed2d959`, `10478de` → `f2e04b5`, `058aa96` | Les événements structurés principaux du serveur portent `timestamp_unix_ms`, y compris refus, saturation et purge FDB ; l'audit distingue mTLS/Ed25519 et preuve NDIS. [Preuves C](../lab/evidence/phase10-realdata-trial/phase10d-agent-c-20261103/README.md). |

L'audit A a vérifié l'archive corrigée annoncée, SHA-256 `E87BED0ABDD2BF4D6596DC64C72BA344732AD8F7FE8C935DC8C59E2EA3E5D676`. Sur 192 fichiers, 190 sont identiques à une publication autonome locale du HEAD ; `Kermaria.Agent.dll` et sa PDB diffèrent. Leur provenance exacte reste **non établie** par cette comparaison. La copie signée du script actuellement dans la VM couvre la source *avant* `f0e1cc4` : le garde SID nouveau n'est ni signé dans cette copie ni déployé. Aucun paquet de service n'a été installé. Le contrôle automatique a aussi refusé le nettoyage des dossiers temporaires de publication du worktree A (`blocked by policy`) ; ils restent hors commit et n'ont pas été déplacés ou supprimés par un autre canal.

### Vérifications après intégration

| Commande ou suite sur la branche intégrée | Code | Portée |
| --- | ---: | --- |
| `powershell.exe -NoProfile -File windows/client/Kermaria.Client.Tests/test-service-config.ps1` | 0 | Garde SID, registre et SCM simulés |
| `dotnet run --project windows/client/Kermaria.Client.Tests/Kermaria.Client.Tests.csproj -c Release` | 0 | Suite .NET complète locale, doublures pour les IOCTL de données |
| `security_owner_pause_epoch_test.sh` sous WSL | 0 | Stage/claim et refus après Pause/Restart avec stubs NDIS et ASan/UBSan |
| `cargo test --offline --locked -p kvp-server event_has_usable_timestamp_and_context` sous WSL | 0 | Horodatage et contexte du serveur |

Dans leurs worktrees, A a obtenu les quatre builds .NET agent/tests Debug/Release x64 à code 0, sans avertissement ni erreur, une publication autonome `win-x64` à code 0 et la suite Release à code 0 (30 groupes). B a obtenu 14 groupes du banc de modèles à code 0 ; le banc RX historique a d'abord échoué sur son ancienne attente, puis a rendu 0 après correction. C a obtenu 49 tests Rust réussis et 2 ignorés à code 0, dont certains handshakes QUIC **sur loopback avec trames synthétiques**. Les journaux bruts et leurs limites figurent dans les trois dossiers de preuve. Aucun de ces tests ne relie le SYS chargé au service SCM.

L'audit B confirme en source la DACL SYSTEM, le contrôle du SID à chaque ouverture/IOCTL, les gates d'identité et le contrat `NDIS_RECEIVE_FLAGS_RESOURCES`. `trial_pause_link_test.py` reproduit une complétion de Pause avant le retour physique `PENDING` dans un ordonnanceur fictif : l'acceptation sous NDIS Windows reste à qualifier, sans correction spéculative du pilote. L'audit C confirme l'isolement organisation/hub/port/VLAN/MAC dans l'admission KVP3 et la politique Ed25519. La surveillance d'expiration du serveur est périodique ; la CRL client, optionnelle au démarrage, ne démontre pas une révocation TLS en cours de session. Les compteurs locaux ne mesurent ni perte distante ni réception Windows.

## Périmètre et état observé

Branche de travail `lab/p10-realdata-trial-01`, dans le worktree `p10-realdata-trial-01/source`. Le dépôt principal `main` n'a pas été modifié ; ses tests RX non suivis ont été préservés. L'hôte a été utilisé uniquement pour PowerShell Direct vers la VM `KVP-P10-NDIS-QUAL-01` (VMId `40900de7-8bf6-434e-8575-e626c52ecd14`), reliée au vSwitch Private `vSwitch-KVP-P10-NDIS-QUAL-01`. Aucun changement de réseau, de checkpoint, de pilote, de protection Windows ou de production HOME.BZH ; aucun redémarrage.

Lecture dans l'invité à `2026-11-03T17:41:01Z` puis contrôle final à `17:51:43Z` :

L'[observation horodatée et sérialisée](../lab/evidence/phase10-realdata-trial/phase10d-observation-vm-20261103.json) a reconfirmé à `17:54:49Z` l'identité de la VM, les deux checkpoints préexistants, le hash du SYS, le CAT, l'absence du service et le refus de l'ouverture interactive.

| Élément | Observation directe |
| --- | --- |
| UUID SMBIOS | `13FE9FCB-2000-4CD0-A46A-7D1D2E6ECF10`, distinct du VMId |
| Service noyau | `KermariaVpnLab` `Running` |
| PnP | `Kermaria VPN Ethernet LAB_ONLY`, `ROOT\DEVGEN\{E1990899-7114-4F41-849B-3DEDF0E56199}`, `OK`, code 0 |
| Interface | `Ethernet 2`, version `0.0.1.4`, MAC `C6-6D-DD-FE-5A-FB`, `Disconnected` |
| Driver Store | `oem1.inf` |
| SYS chargé | 73 216 octets, SHA-256 `178BFB042BEDAF3BC8A8947DDFAC767A264BE54FAB8B73A68FB0E4CC683C5D7E`, identique au Release de `572a00b` |
| CAT dans Driver Store | SHA-256 `17D1A2345A496D9D5D71B720248802FE97037292FD3238E0B3CCE79FFDDFECDD`, Authenticode `Valid` |
| Service Windows | `KermariaVpnLabAgent` absent avant et après les essais |
| Checkpoints | 2 existants, aucun ajouté |

`Get-AuthenticodeSignature` sur le SYS isolé retourne `NotSigned` ; le CAT du Driver Store est valide. Cette observation n'est pas une qualification de signature de production, HVCI ou Windows Server 2025.

## IPC et essais locaux

L'ouverture de `\\.\KermariaVpnLabControl` depuis une session administrateur interactive de la VM a produit `PASS_ACCESS_DENIED_ADMIN`, contrôle négatif de la DACL réelle. Le test positif sous SID `KermariaVpnLabAgent`, le claim concurrent et les refus KVK1 réels n'ont pas été exécutés. Le paquet autonome du service historique `8f812c9` et son script ont été comparés à leurs SHA-256 du manifeste, puis transférés en mémoire via PowerShell Direct et vérifiés dans la VM (ZIP de 33 372 756 octets, SHA-256 `FAB31CCBD1D8C6A8D72DB4BB14329466444084D6EFF0B09EC5DC0225F29A0091`). **Avant l'installation**, l'exécution de `service-lab.ps1` a été refusée par la politique d'exécution de l'invité. Aucun service SCM n'a été créé. Aucune autre méthode d'installation ni changement de politique n'a été tenté.

Une commande de nettoyage du ZIP de transfert et de son répertoire de staging dans la VM a été rejetée par le contrôle automatique d'exécution (`blocked by policy`). Ces seuls fichiers inertes restent dans `C:\KVP-LAB\Service-Phase10D\` ; la copie ZIP locale reste sous `%LOCALAPPDATA%\KermariaVPN\BuildRuns\p10d-service-ipc-transfer.zip`. Aucun secret ni certificat privé n'y est inclus. Le blocage doit être traité par la voie d'administration autorisée ; ne pas reformuler la commande rejetée pour le contourner.

Le correctif de test `c2fb6e6` remet l'horloge fictive du banc candidat hors d'un `#if` réservé à DATA_TRIAL. Son échec initial était une erreur de compilation du banc C, sans changement du pilote. Les tests locaux suivants ont rendu 0 sous WSL : `trial_adapter_resolver_test.sh`, `trial_build_flags_guard_test.sh`, `security_candidate_data_test.sh` après correctif, `readiness_contract_trial_test.sh`, `ownership_rx_pipeline_test.py`, `trial_effect_producers_test.py`, `trial_admission_invariants_test.py`, `security_trial_data_closed_test.sh` et `adversarial_pause_order_test.sh`. Ils emploient des stubs NDIS et ne prouvent ni l'acceptation des NBL par Windows ni les courses Pause/Halt sous le pilote chargé.

La revue du service a livré `f55381d`, `79c560a`, `14f9a5a` et `eb95d6f`. Après KVL0, la première lecture QUIC terminée ne détruit plus à tort la présence RX ; avant ACK, une lecture anticipée reste refusée. Une perte de KPH1 pendant un IOCTL bloqué signale maintenant l'arrêt au propriétaire du bail avant d'attendre le drainage ; la cause initiale est conservée même si la pompe sœur annulée termine d'abord. Des compteurs distinguent erreurs TX/RX, rejets locaux, trames sans écriture locale confirmée et erreurs du chemin ; la perte distante reste explicitement `not_measured`. Aucun de ces correctifs de source n'a été publié dans la VM.

La [preuve locale du service](../windows/client/preuves/phase10d-service-20261103/README.md), commit `a25c391`, contient les quatre compilations .NET SDK 10.0.403 agent/tests Debug et Release x64 (codes 0, zéro avertissement, zéro erreur), la suite complète Release (code 0, 30 groupes) et la suite ciblée Debug `--phase10d-service` (code 0). Les tests négatifs couvrent l'identité, MAC, VLAN, ACK et les races d'arrêt avec doublures IOCTL ; certains contrôles de pipe/DACL et de chaîne de certificats appellent les API Windows réelles. Aucun handshake QUIC ni IOCTL NDIS natif n'est prouvé par cette campagne. Un premier échec de suite, qui exposait une perte de cause dans la course des pompes, est conservé avec sa correction et sa relance réussie.

## Compilation et contrôles de paquet

La source pilote effectivement chargée reste `572a00b`. Sa [campagne EWDK exacte](../lab/evidence/phase10-realdata-trial/wdk-p10-final-ndis-572a00b-01/README.md) a produit Debug x64 et Release x64 avec code 0, zéro avertissement et zéro erreur. Le [prévol du paquet](../lab/evidence/phase10-realdata-trial/package-p10-final-package-572a00b-01/README.md) rapporte `InfVerif /w`, `Inf2Cat /nocat` et `Inf2Cat` à code 0. Ces contrôles précèdent la signature actuelle du CAT. Aucune source du pilote n'a changé pendant 10D et aucun nouveau build WDK n'a été revendiqué.

## Critères de clôture

| Critère 10D | Résultat |
| --- | --- |
| IPC pilote/service positif et négatif | **Partiel** : refus réel de l'administrateur ; service absent, positif non testé |
| TX_PULL depuis une émission Ethernet Windows | **Non testé** : lien `Disconnected`, aucune admission |
| RX_PUSH avec indication NDIS et réception Windows | **Non testé** : aucun pair admis, aucune trace NDIS RX |
| Raccordement au QUIC mTLS et isolation organisation/hub | **Non testé avec NDIS** : seule la source et la recette synthétique antérieure existent |
| `KVB2 → bail → deux présences → KVL0 → Connected` | **Non testé dans la VM** : aucun service SCM ; pas de `Connected` forcé |
| Compteurs, rejets, pertes et journaux corrélés | **Partiel en source** : compteurs OID, traces de stages et nouveaux compteurs locaux ; aucune mesure TX/RX réelle ni perte QUIC sur ce chemin |
| Stabilité élémentaire IPC/TX/RX | **Non testée sur le pilote chargé** ; bancs locaux uniquement |

## Anomalies et conditions pour reprendre 10D, puis ouvrir 10E

1. Faire traiter le refus du transfert de l'archive corrigée par une procédure d'administration explicitement autorisée, sans emprunter un autre canal pour contourner le contrôle. Revalider le paquet du service choisi, son SHA-256, le SID SCM et un retour arrière ciblé avant installation dans cette seule VM. La copie signée du script et `AllSigned` sont déjà observées ; le service corrigé n'est toujours pas déployé.
2. Fournir une campagne mTLS/Ed25519 LAB_ONLY non expirée, les profils exacts organisation/hub/port/VLAN/MAC et un serveur de recette isolé. Vérifier KVB2, bail, deux présences, KVL0 et le retrait de `Connected` à la révocation, sans assertion locale non authentifiée.
3. Capturer une trame réellement émise par la pile Windows, puis corréler TX_PULL, écriture QUIC locale, relais serveur, lecture du pair, RX_PUSH, indication NDIS et réception Windows. Le succès de `RX_PUSH` seul n'atteste pas l'indication différée du worker.
4. Relever les compteurs OID, les journaux horodatés service/serveur et les rejets, puis qualifier les durées de vie NBL, Pause/Halt, CLEANUP concurrent et pertes de présence sous la VM chargée. Vérifier en particulier l'ordre de complétion de Pause sous NDIS réel, ainsi que les bornes d'expiration et la révocation TLS pendant une session si ces propriétés sont revendiquées. Les essais Ethernet bidirectionnels approfondis et les cycles de réinstallation restent pour 10E.

Tant que les étapes 1 à 4 ne disposent pas de preuves runtime corrélées, **10D reste ouverte** et 10E ne peut pas être déclarée prête sur la base de mocks.
