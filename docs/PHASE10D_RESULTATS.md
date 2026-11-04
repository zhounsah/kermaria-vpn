# Phase 10D — résultats au 3 novembre 2026

**Mise à jour du 4 novembre à 00:05 :** la sonde IPC native du service SCM installé a désormais produit `kernel_ipc_probe: PASS` dans QUAL pour KVC1/KVO2/KVB1 exclusif et refus des données sans admission. Le service s'est arrêté et sa configuration temporaire a été retirée. Les affirmations historiques ci-dessous concernant l'absence de lancement ou d'événement positif décrivent les campagnes du 3 novembre. Le [rapport nocturne](PHASE10D_10E_RAPPORT_NUIT_20261104.md) et la [preuve IPC](../lab/evidence/phase10-realdata-trial/overnight-ipc-scm-20261104/README.md) donnent l'état courant et les limites : transport et données réels toujours non prouvés.

## Décision

**10D non clôturée ; IPC natif : GO limité.** Le 4 novembre à 00:02:17 (heure de Paris), les événements Application 248–250 archivés montrent kernel_ipc_probe: PASS dans la VM QUAL sous le service SCM installé. La sonde historique vérifie KVC1, KVI2/KVO2, KVB1 exclusif et refus TX/RX avant admission ; la corroboration indépendante de chaque IRP et du jeton éphémère reste absente. KermariaVpnLabAgent est revenu à Stopped (manuel, LocalSystem, SID type 1), le pilote est Running, PnP code 0, et Ethernet 2 est Disconnected. L'ancien refus automatique concerne les campagnes précédentes ; cette preuve positive a été obtenue lors d'une exécution ultérieure explicitement autorisée et documentée, non par contournement. Le transport KVB2/KBR0 → bail → KPR1/KPH1 → KVL0 et les huit étapes Windows/NDIS/QUIC n'ont pas de preuve native ; **NO-GO pour la clôture 10D et l'ouverture 10E**. Voir la [preuve IPC](../lab/evidence/phase10-realdata-trial/overnight-ipc-scm-20261104/README.md) et le [rapport nocturne](PHASE10D_10E_RAPPORT_NUIT_20261104.md).

## Suite orchestrée depuis `a8c37e5` — 3 novembre, après 22:06 UTC

Le HEAD initial `a8c37e56e34f97c5a79ac37871fe1406151eb706` et l'arbre propre ont été vérifiés. Trois sous-agents ont réellement travaillé en parallèle sur des worktrees et périmètres séparés. La limite initiale de threads a été levée en fermant les agents déjà terminés de la campagne précédente. Après lancement des trois nouveaux agents, l'orchestrateur a utilisé l'attente native, sans modification ni test pendant leur exécution : de `22:06:48` à au plus tard `22:11:09` UTC, environ **4 min 21 s** (borne supérieure de la mesure).

| Lot | Résultat et preuve | Commit du lot → branche intégrée |
| --- | --- | --- |
| A, probe SCM/IPC | [Stades horodatés et codes fixes](../windows/client/preuves/phase10d-after-a8c-a/README.md) pour ouverture, capacités, identité, KVB1, concurrent et refus TX/RX. Aucun message brut d'exception, MAC ou trame dans les événements. Autotest natif non exécuté. | `e65d2e1` → `4c6112e` |
| B, contrat NDIS | [Audit KVB1/KVB2 et admission](PHASE10D_NDIS_CONTRAT_APRES_a8c37e5.md), [essais et corrections du banc](../lab/evidence/phase10-realdata-trial/phase10d-after-a8c-b/README.md). KVB1 ne franchit pas KPR1 ; KVB2, bail, epoch, nonce, deux présences et ACK sont examinés sous stubs. Aucun SYS/INF modifié. | `c516f4d`, `9b5fdb4` → `67ad992`, `be0db14` |
| C, corrélation | [Évaluateur hors VM](../scripts/phase10d-correlation/README.md) des huit étapes Windows TX → Windows RX. Il signale les lacunes et rend toujours `NON PROUVÉ`, y compris pour un relevé déclaré réel et complet, faute de vérification indépendante. Aucun code QUIC de production changé. | `19a3272` → `37a12d6` |

Les [journaux et codes de la branche intégrée](../lab/evidence/phase10-realdata-trial/phase10d-orchestrator-after-a8c37e5/README.md) établissent : build .NET 10 agent Release code 0, zéro avertissement/erreur ; suite client Release code 0, **31 groupes** dont probe simulé ; quatre bancs C avec stubs NDIS et ASan/UBSan codes 0 ; cinq tests Python code 0 ; suite Rust serveur/transport code 0, **50 réussis, 2 ignorés**, avec QUIC loopback synthétique. L'exemple de corrélation synthétique rend le code **2 attendu**, `NON PROUVÉ`, et liste sept étapes manquantes. Les preuves EWDK Debug/Release x64 et INF restent celles de `572a00b` : aucun nouveau build WDK et aucun changement du pilote chargé.

Deux échecs intermédiaires ont révélé des **erreurs du nouveau banc B**, corrigées avant intégration : compilation candidat code 1 parce que le cas DATA_TRIAL était hors de sa garde ; assertion DATA_TRIAL code 1 parce que KPR1 est en fait refusé depuis KVB1. Les quatre bancs ont ensuite passé. Le WSL du sous-agent B ne répondait initialement pas, même à `/bin/true` ; ses essais interrompus ne sont pas comptés comme validation. Le lot A a aussi conservé ses échecs intermédiaires de build et de test, puis ses relances réussies dans son dossier de preuve.

L'autotest SCM natif refusé par le contrôle d'exécution n'a été ni relancé, ni reformulé, ni déporté vers un autre outil. Aucun accès VM ou changement du pilote, de l'hyperviseur, du vSwitch, des checkpoints ou de la production n'a eu lieu dans cette suite. Les événements du probe sont préparés en source, mais aucun `kernel_ipc_probe` réel sous le SID SCM n'est disponible. La sonde KVB1 ne valide pas la voie active KVB2/KBR0, l'admission QUIC, la durée de vie NBL ni le chemin de données Windows. Les huit étapes de corrélation restent à établir par preuves Windows et journaux authentifiés ; **NO-GO pour la clôture 10D et pour 10E**.

## Continuation multi-agents depuis `da6f9d8` — 3 novembre, 20:35–20:45 UTC

La branche `lab/p10-realdata-trial-01` était propre à `da6f9d8e73a728e9de99aaf43052baf8addd6e0b` avant intervention. Trois sous-agents ont travaillé en parallèle dans des worktrees séparés, sur des chemins distincts. L'orchestrateur est resté en attente passive après leur lancement : fenêtre mesurée de `20:35:05` à `20:41:51` UTC, soit environ 6 min 46 s (borne supérieure incluant la réception du dernier résultat). Aucune compilation, analyse ou modification de l'orchestrateur n'a eu lieu pendant cette fenêtre.

| Lot | Travail et preuve | Commits du lot → intégration |
| --- | --- | --- |
| A, service et paquet | [Audit de provenance, publication et script signé](../windows/client/preuves/phase10d-cont-a-da6f9d8/README.md). Différence DLL établie par la révision intégrée `b6e3ed4` contre `da6f9d8` ; 19 sommes de documents PDB identiques sur 20, chemins différents et `AssemblyInfo.cs` généré différent. Aucune modification du service exécutable. | `4fa6a09` → `31ea171` |
| B, NDIS et IPC | [Audit et test de course TX](../lab/evidence/phase10-realdata-trial/phase10d-cont-b-da6f9d8/README.md). Nouveau banc de staging après purge, sans modification du pilote exécutable ni de l'INF. | `e994116` → `cec6f50` |
| C, QUIC et observabilité | [Audit et journaux Rust](../lab/evidence/phase10-realdata-trial/phase10d-cont-c-da6f9d8/README.md). Trace de trames locale opt-in `KVPN_LAB_FRAME_TRACE=LAB_ONLY`, bornée à 256 événements par processus, sans contenu de trame ; empreinte SHA-256, longueur, session, port et heure. La mise en file ne prouve pas la livraison. | `eacafee`, `2243aff` → `a2bbbf4`, `7539e21` |

La copie **locale** nouvellement signée de `service-lab.ps1` a été contrôlée `Valid` par A, SHA-256 `EEB0BBCCDC9DD8F340C5EF6926E884C590DC42CAED1AA9832F7627BCF4FA8FDD`. La signature et le préfixe de source correspondent au script avec garde SID de `f0e1cc4`, avec un CRLF supplémentaire avant la signature. Cette copie n'est **pas** celle, plus ancienne, observée dans la VM ci-dessous. L'archive corrigée, SHA-256 `E87BED0ABDD2BF4D6596DC64C72BA344732AD8F7FE8C935DC8C59E2EA3E5D676`, correspond au dossier historique de publication ; sa révision déclarée est `b6e3ed4`, non `da6f9d8`. Ces constats expliquent les écarts DLL/PDB observés, sans attester tous les intrants ni une reconstruction bit à bit du paquet. Le refus antérieur du transfert n'a été retenté par personne ; aucune opération VM ni installation n'a eu lieu dans cette continuation.

### Vérifications sur les worktrees et la branche intégrée

| Exécution | Résultat | Portée |
| --- | --- | --- |
| A : publication autonome Release `win-x64` et test du garde SID | Codes 0 | Publication locale ; garde testé avec SCM/registre simulés. Script signé contrôlé localement `Valid`. |
| B : `trial_queue_epoch_test.sh`, `security_trial_data_closed_test.sh`, `security_owner_pause_epoch_test.sh`, `security_control_rundown_close_test.sh` | Codes 0 | Stubs NDIS, ASan/UBSan ; la première compilation du nouveau banc a échoué sur trois types absents des stubs, puis le banc corrigé a passé. |
| C : `cargo test --offline --locked -p kvp-server -p kvp-transport-quic` | Code 0, 50 réussis, 2 ignorés | QUIC loopback réel avec trames synthétiques ; aucun NDIS. Test de trace activée et désactivée : codes 0. Une première commande enveloppe a retourné 1 à cause de l'expansion PowerShell ; la commande directe a passé. |
| Intégration : `dotnet publish` agent Release autonome `win-x64`, `dotnet run` suite client Release, test de configuration SCM | Codes 0 | Publication et 30 groupes .NET locaux ; IOCTL de données doublés, sans service SCM. |
| Intégration : les quatre bancs B ci-dessus | Codes 0 | Stubs NDIS et ordonnanceur contrôlé ; aucune indication RX Windows. |
| Intégration : suite Rust serveur/transport et test de trace QUIC opt-in, `cargo fmt --check` | Codes 0 ; suite 50 réussis, 2 ignorés | Le premier appel Rust intégré a échoué en mode offline faute de cache `thiserror` dans le `CARGO_HOME` WSL par défaut ; relance avec le cache Cargo existant sous `/mnt/c/Users/zhounsah/.cargo` réussie. |

Les journaux C montrent deux paires `quic_read_local` / `delivery_queued_local` de même empreinte et de ports opposés dans un test loopback. Ce sont des **trames synthétiques** ; aucun compteur, TX_PULL, RX_PUSH ou NBL de la VM n'y participe. La trace est inactive par défaut. Son empreinte peut identifier un trafic répété : réserver ce mode de diagnostic au laboratoire.

Les preuves EWDK Debug/Release x64 et `InfVerif`/`Inf2Cat` de `572a00b` restent les seules preuves de compilation/paquet du pilote chargé : aucune source exécutable du pilote ni INF n'a changé dans cette continuation et aucun nouveau build WDK n'a été lancé. Aucun état SCM, jeton de SID, ACL effective, rollback ou `Connected` réel n'a été vérifié depuis la dernière observation VM décrite plus bas. L'ouverture IPC positive, la durée de vie NBL sous Windows, TX Ethernet Windows, RX indiqué par NDIS et le raccordement NDIS ↔ service ↔ QUIC restent à prouver après traitement régulier du blocage de transfert. Les essais approfondis de 10E ne sont pas engagés.

## Reprise orchestrée du 3 novembre, 19:09 UTC

Le [prévol en lecture seule effectué à cette heure](../lab/evidence/phase10-realdata-trial/phase10d-orchestrator-readonly-20261103.json) confirmait la VM et son commutateur `Private`, avec les deux checkpoints préexistants. Le SYS `572a00b` était `Running` et identique par SHA-256 ; `Ethernet 2` était `Disconnected` et le service SCM encore absent. La copie **signée** de `service-lab.ps1` alors présente dans la VM avait l'empreinte `22D8D9E440A33AB274309A24F74A63979F6222A2CC0B79706BCF71FA902C6324`, une signature `Valid` et la politique locale observée `AllSigned`. Les certificats publics racine et éditeur attendus étaient présents. La preuve SCM plus récente en tête du rapport remplace cet état historique.

Le dossier de reprise `PHASE10D_CODEX_SOUS_AGENTS_20261103.md` signale un **refus du contrôle de sécurité de l'outil ChatGPT lors du transfert automatique de l'archive du service corrigé**. Cette action n'a pas été retentée. Le vieux paquet qui reste dans `C:\KVP-LAB\Service-Phase10D\` ne contient pas les correctifs de source récents ; il n'a pas été installé. La signature et la politique Windows sont maintenant vérifiées en lecture seule, sans essai d'exécution du script signé ; elles ne règlent pas le refus de transfert. Les sections historiques ci-dessous décrivent l'essai antérieur à `AllSigned`.

### Sous-agents A, B et C : code intégré

Trois worktrees indépendants issus de `b6e3ed4` ont été utilisés en parallèle. Leurs périmètres de fichiers étaient distincts ; leurs commits ont été revus puis appliqués sur `lab/p10-realdata-trial-01` :

| Lot | Source du sous-agent → commit intégré | Résultat |
| --- | --- | --- |
| A, service/SCM | `6af87e9` → `f0e1cc4` | `service-lab.ps1` vérifie `ServiceSidType=1` (`unrestricted`) après configuration et avant tout démarrage ; test de registre/SCM simulés. [Preuves A](../windows/client/preuves/phase10d-agent-a-20261103/README.md). |
| B, pilote/IPC | `5809332`, `2d7fd71` → `55d520f`, `b51e25c` | Diagnostic local SID Windows/source ; ancien banc RX corrigé pour exiger le refus d'un worker périmé après Pause/Restart, puis la libération du stage et du claim. **Aucune source exécutable du pilote changée.** [Preuves B](../lab/evidence/phase10-realdata-trial/phase10d-agent-b-20261103/README.md). |
| C, QUIC/admission | `ed2d959`, `10478de` → `f2e04b5`, `058aa96` | Les événements structurés principaux du serveur portent `timestamp_unix_ms`, y compris refus, saturation et purge FDB ; l'audit distingue mTLS/Ed25519 et preuve NDIS. [Preuves C](../lab/evidence/phase10-realdata-trial/phase10d-agent-c-20261103/README.md). |

L'audit A a vérifié l'archive corrigée annoncée, SHA-256 `E87BED0ABDD2BF4D6596DC64C72BA344732AD8F7FE8C935DC8C59E2EA3E5D676`. Sur 192 fichiers, 190 sont identiques à une publication autonome locale du HEAD ; `Kermaria.Agent.dll` et sa PDB diffèrent. Leur provenance exacte restait **non établie par cette comparaison**. À cette date, la copie signée du script dans la VM couvrait la source *avant* `f0e1cc4` : le garde SID nouveau n'était pas encore signé dans cette copie ni déployé. Aucun paquet de service n'avait alors été installé. Le contrôle automatique avait aussi refusé le nettoyage des dossiers temporaires de publication du worktree A (`blocked by policy`) ; ils étaient restés hors commit, sans déplacement ou suppression par un autre canal.

### Vérifications après intégration

| Commande ou suite sur la branche intégrée | Code | Portée |
| --- | ---: | --- |
| `powershell.exe -NoProfile -File windows/client/Kermaria.Client.Tests/test-service-config.ps1` | 0 | Garde SID, registre et SCM simulés |
| `dotnet run --project windows/client/Kermaria.Client.Tests/Kermaria.Client.Tests.csproj -c Release` | 0 | Suite .NET complète locale, doublures pour les IOCTL de données |
| `security_owner_pause_epoch_test.sh` sous WSL | 0 | Stage/claim et refus après Pause/Restart avec stubs NDIS et ASan/UBSan |
| `cargo test --offline --locked -p kvp-server event_has_usable_timestamp_and_context` sous WSL | 0 | Horodatage et contexte du serveur |

Dans leurs worktrees, A a obtenu les quatre builds .NET agent/tests Debug/Release x64 à code 0, sans avertissement ni erreur, une publication autonome `win-x64` à code 0 et la suite Release à code 0 (30 groupes). B a obtenu 14 groupes du banc de modèles à code 0 ; le banc RX historique a d'abord échoué sur son ancienne attente, puis a rendu 0 après correction. C a obtenu 49 tests Rust réussis et 2 ignorés à code 0, dont certains handshakes QUIC **sur loopback avec trames synthétiques**. Les journaux bruts et leurs limites figurent dans les trois dossiers de preuve. Aucun de ces tests ne relie le SYS chargé au service SCM.

L'audit B confirme en source la DACL SYSTEM, le contrôle du SID à chaque ouverture/IOCTL, les gates d'identité et le contrat `NDIS_RECEIVE_FLAGS_RESOURCES`. `trial_pause_link_test.py` reproduit une complétion de Pause avant le retour physique `PENDING` dans un ordonnanceur fictif : l'acceptation sous NDIS Windows reste à qualifier, sans correction spéculative du pilote. L'audit C confirme l'isolement organisation/hub/port/VLAN/MAC dans l'admission KVP3 et la politique Ed25519. La surveillance d'expiration du serveur est périodique ; la CRL client, optionnelle au démarrage, ne démontre pas une révocation TLS en cours de session. Les compteurs locaux ne mesurent ni perte distante ni réception Windows.

## Périmètre et état observé avant l'installation SCM (historique)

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
| IPC pilote/service positif et négatif | **GO limité observé à 00:02:17 le 4 novembre** : événement Application kernel_ipc_probe: PASS sous service SCM installé, KVC1/KVO2/KVB1 exclusif et refus TX/RX avant admission selon le binaire historique. Aucun tracing indépendant des IRP/jeton ; KVB2 et données non couverts. |
| TX_PULL depuis une émission Ethernet Windows | **Non testé** : lien `Disconnected`, aucune admission prouvée |
| RX_PUSH avec indication NDIS et réception Windows | **Non testé** : aucun pair admis, aucune trace NDIS RX réelle |
| Raccordement au QUIC mTLS et isolation organisation/hub | **Non testé avec NDIS** : seule la source et la recette synthétique antérieure existent |
| `KVB2 → bail → deux présences → KVL0 → Connected` | **Non testé dans la VM** : service arrêté, aucune exécution du parcours actif ; pas de `Connected` forcé |
| Compteurs, rejets, pertes et journaux corrélés | **Partiel en source** : compteurs OID, stades IPC et traces locales ; évaluateur de corrélation hors VM, mais aucune mesure TX/RX réelle ni perte QUIC sur ce chemin |
| Stabilité élémentaire IPC/TX/RX | **Non testée sur le pilote chargé** ; bancs locaux uniquement |

## Anomalies et conditions pour reprendre 10D, puis ouvrir 10E

1. **IPC KVB1 déjà prouvé avec limites** dans la VM QUAL : préserver les événements Application 248–250, les empreintes SYS/EXE/DLL et l'exception Start-Service associée à l'arrêt rapide de la sonde ; aucun nouvel autotest n'est nécessaire pour reproduire cette preuve. Pour le chemin actif, vérifier les binaires exacts, la signature et les identités du service puis obtenir une procédure expressément autorisée couvrant KVB2/KBR0, bail, présences, KVL0 et les traces natives. La topologie QUAL actuellement isolée du relais reste une condition bloquante séparée.
2. Fournir une campagne mTLS/Ed25519 LAB_ONLY non expirée, les profils exacts organisation/hub/port/VLAN/MAC et un serveur de recette isolé. Vérifier KVB2, bail, deux présences, KVL0 et le retrait de `Connected` à la révocation, sans assertion locale non authentifiée.
3. Capturer une trame réellement émise par la pile Windows, puis corréler TX_PULL, écriture QUIC locale, relais serveur, lecture du pair, RX_PUSH, indication NDIS et réception Windows. Le succès de `RX_PUSH` seul n'atteste pas l'indication différée du worker.
4. Relever les compteurs OID, les journaux horodatés service/serveur et les rejets, puis qualifier les durées de vie NBL, Pause/Halt, CLEANUP concurrent et pertes de présence sous la VM chargée. Vérifier en particulier l'ordre de complétion de Pause sous NDIS réel, ainsi que les bornes d'expiration et la révocation TLS pendant une session si ces propriétés sont revendiquées. Les essais Ethernet bidirectionnels approfondis et les cycles de réinstallation restent pour 10E.

Tant que l'admission QUIC/NDIS native, le transfert corrélé Windows et les conditions de stabilité/retour arrière ne sont pas prouvés, **10D reste ouverte** et 10E ne peut pas être déclarée prête sur la base de mocks.
