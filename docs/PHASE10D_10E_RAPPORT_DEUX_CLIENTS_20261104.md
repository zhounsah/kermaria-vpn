# Kermaria VPN — reprise deux DATA_TRIAL et retour arrière, 4 novembre 2026

**Branche LAB_ONLY : `lab/p10-realdata-trial-01`, base `71295a1`.** Ce rapport reprend la [preuve native QUAL ↔ QUIC ↔ pair logiciel](PHASE10D_10E_RAPPORT_REPRISE_NATIVE_20261104.md) sans la répéter. Trois chantiers indépendants ont été délégués, attendus puis intégrés. Aucune VM `KERMARIA-SRV-*` ni donnée de production n'a été modifiée. Les changements Hyper-V portent uniquement sur la nouvelle VM jetable R sans réseau ; aucun pilote ou paramètre de sécurité des clients existants n'a été changé.

## Verdicts vérifiés

| Chantier / gate | Résultat | Limite décisive |
| --- | --- | --- |
| Second client Windows DATA_TRIAL | **NO-GO installation/chargement** | [Relevé natif du paquet](../lab/evidence/phase10-realdata-trial/second-client-20261104/package-readonly.json) : INF/SYS/CAT de tailles et SHA-256 attendus ; SYS et CAT `NotSigned`. Le SignTool `/kp` historique a rendu 1. Aucune filière de signature autorisée distincte du refus de l'outil n'est établie. B reste sans miniport Kermaria observé, avec Secure Boot actif. |
| Retour arrière sur R isolée | **GO limité à R** | [Restauration native](PHASE10E_ROLLBACK_NATIVE_20261104.md) par VMId et checkpoint ID ; témoin initial restauré, témoin post-checkpoint absent, Windows et services redémarrés, code `ROLLBACK_R_PASS` 0. R n'est pas une copie de B après installation de pilote, ni de QUAL chiffrée. Leur retour arrière destructif reste NO-GO. |
| `early_revoke_unconfirmed` | **Correctif local prêt ; cause native NO-GO** | [Diagnostic et reprise KVX1](PHASE10E_EARLY_REVOKE_20261104.md) compilés et testés code 0 sur doubles, non déployés. Les anciens événements 502/634 ne donnent aucun code d'erreur ; une course `STATUS_DEVICE_BUSY` est démontrable en source, sans preuve qu'elle fut la cause native. Pause/Restart/Halt et réinstallation ne sont pas ouverts. |
| Ethernet bidirectionnel Windows ↔ Windows | **NO-GO, non essayé** | Un seul miniport DATA_TRIAL qualifié est disponible. Les deux MAC PnP réelles ne sont pas connues ; pas de nouvelle PKI, de deuxième session DATA_TRIAL ni de huit étapes Ethernet dans chaque sens. |

Le gate 10D IPC de la campagne précédente reste **GO borné** ; le transport prouvé avec QUAL et un pair logiciel reste valide dans ce périmètre. Il n'est pas extrapolé à deux DATA_TRIAL. Aucun résultat local de cette reprise n'est appelé une validation NDIS Windows.

## Paquet et second client

Sur `KVP-WDK-BUILD-LAB`, la collecte à 08:21 UTC a retrouvé INF SHA-256 `1A9D9C37F60D5677C9468BF9AC6E0117EEF9E7FD25528BEA2FE23D05279EADE1`, SYS `99BA3F191D22E902A649D56FBB47F3EB6626CA6337A6B91FEC60513BCC97E267` et CAT `BF64E94E198770FDC9FC4377F516669EDD53B56BCE38084680C3455751BF9FD4`. Le [manifeste](../lab/evidence/phase10-realdata-trial/second-client-20261104/manifest.json) et le [contrôle](../lab/evidence/phase10-realdata-trial/second-client-20261104/package-check.json) concordent, code 0. L'INF et le CAT ont passé InfVerif/Inf2Cat historiques, sans signature. Le [contrôle de provenance](../lab/evidence/phase10-realdata-trial/second-client-20261104/Test-SourceProvenance.ps1) repassé sur le HEAD intégré retourne `PROVENANCE_MATCH_ONLY`, code 0 : l'arbre `windows/driver` reste identique à la source `70b1710`. Il ne prouve ni confiance de signature ni installation. Le service .NET a changé par les commits de révocation et devra être republié avec un hash neuf avant un prochain déploiement.

Le prévol B observe Windows 11 Professionnel build 26200, Secure Boot actif, aucun périphérique Kermaria par le filtre PnP. Le refus antérieur du contrôle de sécurité sur la signature n'a été ni relancé, ni reformulé, ni déplacé vers un autre canal ; utiliser un paquet signé extrait de QUAL pour éviter cette étape a également été exclu. Les filières Microsoft décrites dans la [note second client](PHASE10D_SECOND_CLIENT_20261104.md) restent à rendre effectivement disponibles et vérifiables pour ce paquet exact. L'utilisateur a autorisé les modifications du laboratoire ; cette autorisation ne remplace pas une signature valide ni le résultat du contrôle de sécurité de l'outil.

## Retour arrière réel et portée

R est `KVP-P10E-ROLLBACK-R-20261104`, VMId `06f935d6-4d99-4162-88a4-d347faa6e928`, Gen2 sur `F:\KVP-P10E-ROLLBACK-R-20261104`, sans aucune carte réseau, Secure Boot et vTPM actifs. Le média Windows 11 25H2 a été haché, l'installation neuve a démarré sous PowerShell Direct. Le checkpoint standard créé VM arrêtée a l'ID `744b62c6-d18e-49e4-8816-d0ac381cfcaa`. Le [témoin avant](../lab/evidence/phase10-realdata-trial/rollback-native-20261104/r-baseline.json) portait SHA-256 `63068F91582DC72F614D29273907FC8A26AB58AF33C3DA55D983CDAA47F6AE1D`. Après modification du premier témoin et ajout du second, `Restore-VMSnapshot` a été appliqué à **ce VMId et cet ID de checkpoint**, jamais à A/B/QUAL. Le [contrôle après](../lab/evidence/phase10-realdata-trial/rollback-native-20261104/r-after.json) donne à nouveau ce hash, absence du second témoin, `EventLog`/`RpcSs`/`Winmgmt` Running, Secure Boot On, vTPM prêt, code 0. R demeure Running avec son checkpoint et zéro carte. L'orchestrateur a relu à 08:45–08:46 UTC VMId, checkpoint, carte, témoin et services sans répéter la restauration.

R partage version/édition Windows, Secure Boot et état de chiffrement initial avec B, mais ne contient pas son futur pilote ni son état complet. QUAL diffère et son volume est chiffré. **La méthode prouvée sur R ne couvre pas un remplacement destructif sur B ou QUAL.** La licence de R n'est pas démontrée (`LicenseStatus=5`). TPM-WMI 1040 et `EkCertIsAvailable=false` existaient avant et après la restauration ; l'attestation reste non qualifiée et aucune causalité avec la restauration n'est attribuée. Le credential R DPAPI est conservé hors Git sous `%LOCALAPPDATA%\KermariaVPN\KVPRollbackR.cred.xml`, avec DACL protégée ; aucun secret n'est dans le commit.

## Révocation, code et suites

Le premier correctif journalise la classe d'erreur et le code Win32 borné de `early_revoke_unconfirmed`, ainsi que l'ACK ou le refus de la révocation finale. Le second ajoute jusqu'à six tentatives finales séquentielles espacées de 50 ms **uniquement** si KVX1 retourne `IOException` avec `Win32Exception` 170 (`STATUS_DEVICE_BUSY`) ; elles réutilisent exactement le même nonce et le même contrôle. Un autre résultat ou une occupation persistante conserve la quarantaine. Les tests ciblés intégrés `--phase10e-revoke-diagnostic` ont rendu code 0 : requêtes identiques, succès après occupation, occupation persistante avec refus de rouvrir, erreur d'accès sans répétition. Le build Release de l'agent a rendu code 0 dans le chantier. **Aucun nouveau binaire n'a été chargé sur QUAL** et le correctif n'est pas une preuve native de guérison. Les scénarios Pause/Restart/Halt, CLEANUP, perte QUIC et réinstallation sont spécifiés dans la [note cycle de vie](PHASE10E_EARLY_REVOKE_20261104.md), à exécuter seulement après les gates de signature, de retour cible et de transport.

## Commits, limites et prochaine décision

| Travail | Commit sous-agent | Commit intégré |
| --- | --- | --- |
| Prévol orchestrateur lecture seule | — | `4bbb6ad` |
| Diagnostic révocation | `f591b47` | `f6370c2` |
| Second client, paquet et provenance | `26a51eb` | `ce39bd0` |
| Reprise KVX1 bornée | `52ff1a5` | `e697722` |
| Restauration native sur R | `e839738` | `3db4312` |

Le prochain gate concret est un paquet DATA_TRIAL du commit exact, signé et accepté **par une procédure autorisée** sur une VM jetable isolée avec protections Windows conservées, puis une restauration exécutée sur copie équivalente à cette cible après installation. Alors seulement il sera possible d'obtenir deux MAC PnP DATA_TRIAL, de régénérer la PKI LAB_ONLY et de prouver `Windows TX → TX_PULL → QUIC write → relais → peer QUIC read → RX_PUSH → indication NDIS → Windows RX` dans **les deux sens**. En l'état, ne lancer ni PKI nouvelle à MAC fictives, ni essai Ethernet 10E, ni remplacement/destruction de pilote. Les trois dossiers de transit F: de la campagne précédente restent protégés : leur suppression ciblée avait été refusée par le contrôle de sécurité, sans contournement.

## Reprise au commit `10fd4d8` — C2 indépendante, 4 novembre 2026

Cette section actualise les gates ci-dessus. Trois sous-agents indépendants ont été attendus puis leurs commits revus et intégrés. QUAL, B et R ont gardé leurs VMId et n'ont fait l'objet d'aucune pose ou dépose de pilote ; aucune VM `KERMARIA-SRV-*` ni donnée de production n'a été modifiée. Le nouvel essai porte sur **C2** `KVP-P10D-C2-DISPOSABLE-20261104` (VMId `69cc8775-23ae-4651-90e7-1804cf8ad68b`) créée depuis l'ISO Windows 11 25H2 vérifiée, sur un nouveau VHDX F:. Le [dossier natif C2](PHASE10D_C2_VM_NATIVE_20261104.md) conserve le prévol, la création, l'attache Private, les témoins, le checkpoint, la restauration et la vérification après redémarrage.

| Objectif/gate | Verdict observé | Preuve et limite |
| --- | --- | --- |
| 10D IPC noyau ↔ SCM | **GO borné historique** | La sonde QUAL précédente reste la seule preuve IPC sous SCM ; aucune nouvelle campagne n'a été répétée. |
| 10D transport TX/RX via QUIC | **NO-GO à deux DATA_TRIAL** | Le trajet natif QUAL ↔ QUIC ↔ pair logiciel reste acquis dans son périmètre. C2 n'a aucun miniport Kermaria ; pas de deuxième session DATA_TRIAL. |
| 10E Ethernet Windows ↔ Windows | **NO-GO, non exécuté** | Deux MAC PnP DATA_TRIAL distinctes manquent ; aucune PKI nouvelle ni huit étapes corrélées dans chaque sens. |
| 10E stabilité, déchargement, réinstallation | **NO-GO, non ouvert** | Le retour arrière **préinstallation** sur C2 est `ROLLBACK_C2_PASS`, code 0. Aucun cycle de vie avec le pilote C2 ni retour après installation n'a été testé. |

**Retour arrière C2 effectivement qualifié dans sa configuration actuelle.** Checkpoint standard `c64ff38c-d29f-41be-8496-582400930922` créé avec réseau privé déjà configuré ; après modification de deux témoins, `Restore-VMSnapshot` a visé les ID exacts. Le hash initial `63068F91582DC72F614D29273907FC8A26AB58AF33C3DA55D983CDAA47F6AE1D` est revenu, le second témoin a disparu, Windows 11 25H2 et EventLog/RpcSs/Winmgmt ont redémarré. La carte de transport `00-15-5D-00-D4-4E` est toujours sur `vSwitch-KVP-P10-B` Private, `198.18.20.3/24` sans DNS ni passerelle, sans route ni ping direct vers QUAL. Cette MAC de transport n'est **pas** la MAC PnP du futur miniport. Activation Windows non démontrée (`LicenseStatus=5`) ; TPM-WMI 1040 observé sans causalité établie.

**Paquet exact préparé, installation fermée.** La [procédure de signature](PHASE10D_SIGNATURE_TEST_C2_20261104.md) et le relevé WDK confirment INF `1A9D9C37F60D5677C9468BF9AC6E0117EEF9E7FD25528BEA2FE23D05279EADE1`, SYS `99BA3F191D22E902A649D56FBB47F3EB6626CA6337A6B91FEC60513BCC97E267`, CAT `BF64E94E198770FDC9FC4377F516669EDD53B56BCE38084680C3455751BF9FD4`. Après le rollback, ces trois fichiers ont été copiés et rehachés dans C2 sous `C:\LAB_ONLY\DATA_TRIAL-stage-20261104` : [journal natif](../lab/evidence/phase10-realdata-trial/c2-package-stage-20261104/stage-result.json), code 0, aucun périphérique Kermaria vu. SYS/CAT sont `NotSigned` ; le CAT historique cible `10_GE_X64,Server2025_X64` et sa conformité à Windows 11 25H2 (`10_25H2_X64`) reste à établir. La filière Microsoft d'attestation avec Secure Boot conservé demande un compte Hardware Developer et un certificat EV enregistrés, non établis ici. Le refus antérieur du contrôle de sécurité d'une signature de test n'a pas été contourné. **Aucune commande de signature, installation ou chargement n'a été exécutée sur C2.**

**Agent corrigé publié hors VM.** La [publication LAB_ONLY](PHASE10D_AGENT_PUBLISH_REVOKE_20261104.md) du code intégrant `early_revoke_unconfirmed` a rendu 0 avec .NET SDK `10.0.403`; 192 fichiers et leurs SHA-256 ont été comparés. `Kermaria.Agent.exe` : `914E4D93B6BF7B3987BF3296C322CAEC9C86315ADCA5DAAE5A00430256E74175` (`NotSigned`), `Kermaria.Agent.dll` : `E48326CFDD5DB1348564D6E7E429E08D55FBEE81B0C7CF4312088DFB80B3FEA3` (`NotSigned`), `msquic.dll` : `7B32A336B638570BFF7B2F4782EBDC05B8C70FAC76FDB412F3E8A3C181C32A61` (Microsoft `Valid`). Les tests ciblés code 0 restent sur doubles ; le service corrigé n'a pas été déployé et les événements historiques 502/634 n'ont pas de cause native démontrée.

| Lot | Commit sous-agent | Commit intégré |
| --- | --- | --- |
| Publication agent corrigé | `601f2d2` | `a4cf933` |
| Signature Microsoft et paquet WDK | `6248ae0` | `7bb36b3` |
| C2 et restauration native | `cd35b2f` | `f62dc61` |

Le gate restant n'est plus la création ou la restauration **préinstallation** de C2 : c'est un paquet INF/SYS/CAT conforme à son OS, signé et accepté par une voie légitime. Après ce gate seulement, poser le pilote sur C2, mesurer la MAC PnP réelle et confirmer le retour après installation sur cette cible ; puis créer une PKI LAB_ONLY neuve pour les MAC de QUAL et C2 et corréler les huit étapes Ethernet dans chaque sens. Pause/Restart/Halt, déchargement et réinstallation attendent ces preuves de transport et le retour arrière applicable. Aucun PASS Ethernet ou cycle de vie n'est revendiqué.
