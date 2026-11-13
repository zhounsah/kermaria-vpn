# Audit expert NDIS Pause du 3 novembre 2026

**Décision : conserver l'algorithme asynchrone à sentinelle. La complétion avant le retour physique de `PENDING` est reproductible, mais sa seule occurrence ne démontre pas une violation NDIS. L'exigence locale d'un happens-before entre ces deux événements n'est pas établie par les contrats Microsoft consultés. Ne pas tenter de la fabriquer avec une attente, un worker ou un délai.** La qualification Windows reste nécessaire ; KVL1, ACK, Admit et TX/RX restent fermés.

Périmètre vérifié : branche `lab/p10-realdata-trial-01`, HEAD `c4f3828a6f69957205df6dc93fd88ad73d5a7183`, worktree `%LOCALAPPDATA%/KermariaVPN/BuildRuns/p10-realdata-trial-01/source`. Les trois sources `ndis_skeleton.c`, `ndis_rx_worker_lab.c` et `ndis_link_owner_trial_lab.c` sont identiques à `620e8b0`. Le dossier `lab/evidence/phase10-realdata-trial/wdk-p10-final-ndis-620e8b0-01/` documente le dernier build ; aucun build, contrôle invité, chargement ou essai NDIS réel exécuté dans cet audit. `main` est à `47346a8` ; ses trois entrées non suivies RX sont préservées.

**Contrats établis et limite de la conclusion**

- Une pause doit terminer les envois et attendre le retour des indications RX et des NBL éventuellement prêtés. `SUCCESS` termine synchroniquement ; `PENDING` impose une complétion asynchrone. NDIS n'initie pas Halt/Restart pendant Pausing. Pause ne peut pas échouer. [MiniportPause](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nc-ndis-miniport_pause).
- `NdisMPauseComplete` termine la pause pendante et permet l'état Paused. Sa page ne décrit ni acquittement du retour CPU du callback, ni mécanisme permettant au pilote de l'observer. Elle n'autorise pas non plus explicitement une complétion anticipée. **Le silence n'est pas une garantie positive.** [NdisMPauseComplete](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nf-ndis-ndismpausecomplete).
- Le banc `tracked-before-return` observe un ordre C possible. Il n'observe ni l'état interne NDIS, ni une erreur du vérificateur. Le transformer en assertion de non-conformité serait ajouter une précondition non documentée.
- L'exemple Microsoft netvmini programme un timer avant de retourner `PENDING`. Son délai de 100 ms ne prouve aucun ordre de retour : une préemption peut dépasser ce délai. Cet exemple n'est donc ni la preuve normative recherchée, ni une solution à copier. [Source Microsoft, MPPause et NICScheduleTheResetOrPauseDpc](https://github.com/microsoft/Windows-driver-samples/blob/main/network/ndis/netvmini/6x/adapter.c).
- Ne pas utiliser comme preuve la page générique « Asynchronous I/O and Completion Functions » : elle attribue un retour de statut à `MiniportSendNetBufferLists`, alors que la signature NDIS 6 est `VOID`. Les DDI spécifiques priment. [Signature MiniportSendNetBufferLists](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nc-ndis-miniport_send_net_buffer_lists).

**Implémentation examinée et points de linéarisation**

Les numéros suivants désignent les sources inchangées à `c4f3828`.

| Chemin | Comportement réel et portée |
| --- | --- |
| `ndis_skeleton.c:701` — `KvpPause` | Sous `send_lock`, ferme `stopping`, ajoute une sentinelle et une référence de drainage du lien. Révoque la publication, puis retire la sentinelle et décide `pause_pending` atomiquement. Après le dernier unlock, la branche PENDING ne fait que lire la variable locale `pending` et retourner. |
| `ndis_skeleton.c:839` — `KvpSend` | Les entrées avant fermeture sont comptées. La réservation session/PnP est rendue avant SendComplete ; l'effet détaché et le compteur couvrent le retour de cet appel. Le dernier compteur consomme `pause_pending`, purge, puis appelle PauseComplete sans accès ultérieur à l'adaptateur. Le TX trial reste forcé à FALSE. |
| `ndis_skeleton.c:280,368,403` — Finish et ticket | Le dernier Work/RX produit seul le ticket sous `send_lock`. RX rend son pin avant son dernier compteur. PauseComplete consomme atomiquement le handle du ticket, à adresse propriétaire exacte. Le ticket ne contient pas une référence autorisant des accès après complétion. |
| `ndis_rx_worker_lab.c` | L'indication et ses statistiques précèdent la libération de l'effet ; WorkFinish précède WorkerRelease ; job et pin du worker disparaissent avant PauseComplete. Si un autre dernier producteur gagne entre ces étapes, son Halt peut attendre le worker sur une autre pile ; le worker ne doit plus attendre un callback NDIS à ce stade. |
| `ndis_receive_lab.c` | RX utilise RESOURCES, copie privée, SourceHandle et hint IRQL ; libère NBL/MDL après retour d'Indicate. `KvpReturn` est vide : admissible uniquement tant que tous les RX utilisent RESOURCES. Son commentaire historique « jamais de RX » est obsolète pour le chemin préparé. |
| `ndis_link_owner_trial_lab.c:181,337` | BeginPause ferme les effets ; le timer attend compteurs TX/RX nuls et fin d'indication de lien avant son callback. `owner.lock` est libéré avant indication et callback. La période actuelle de 10 ms déclenche une observation de drainage, elle n'établit aucun ordre avec le retour de Pause. |
| `ndis_skeleton.c:415,425` | Le dernier drainage de lien transfère sa complétion à un work item PASSIVE. Celui-ci efface ses champs et libère son work item avant PauseComplete. Il ne constitue pas une barrière de retour de Pause. Conserver ce changement de contexte pour ne pas coupler une complétion à la pile du timer que Halt devra drainer. |

La restitution des NBL RX au retour avec RESOURCES est documentée, contrairement à une éventuelle restitution après le simple début de l'appel. [NdisMIndicateReceiveNetBufferLists](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nf-ndis-ndismindicatereceivenetbufferlists). Après SendComplete, le pilote ne possède plus les NBL TX ; les références détachées ne permettent pas de les relire. [NdisMSendNetBufferListsComplete](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nf-ndis-ndismsendnetbufferlistscomplete).

**Architecture retenue et preuve locale**

1. `stopping` et les acquisitions de travail sont sérialisés par `send_lock`. La sentinelle interdit que zéro soit atteint pendant les accès préparatoires de Pause. La borne des acquisitions laisse la place aux deux références ajoutées par Pause.
2. Le dernier verrou de Pause décide irréversiblement : compteur nul implique SUCCESS et aucune complétion ; compteur non nul implique dette d'une complétion et retour PENDING, même si cette dette est réglée avant le retour CPU.
3. Un seul décrément voit zéro et `pause_pending=TRUE` sous le verrou ; il consomme ce booléen. Le dernier propriétaire purge avant de notifier NDIS. Les autres producteurs ne doivent plus pouvoir créer d'effet admis.
4. Après publication de cette décision, aucun accès adaptateur n'est permis sur la branche PENDING. Après PauseComplete, aucun accès adaptateur, session, NBL ou job n'est permis sur la pile qui le notifie. Un log futur doit utiliser des valeurs capturées auparavant et un stockage indépendant.
5. Aucune attente de drainage dans Pause ; aucun appel NDIS externe sous les verrous de ce protocole. L'ordre des acquisitions reste liaison → registre → session → bail → send_lock → propriétaire. Pause libère send_lock avant StopByInstance ; le timer libère owner.lock avant son observateur de bail. `StopByInstance` et `KvpSessionLeaseRevoke` invalident sous verrous sans attendre les effets.

Entrelacement critique : CPU A publie la dette sous verrou ; CPU B termine SendComplete, rend effet/pin, consomme la dette, purge, notifie ; CPU A retourne sa constante locale. **Le code local n'exige pas que A ait déjà retourné pour que B termine.** Cette preuve porte sur l'ownership et l'unicité, pas sur l'acceptation de l'ordre par l'implémentation NDIS.

Une attente synchrone inverserait cette propriété : SendComplete → Pause → attente du compteur TX → retour de SendComplete. Le même cycle existe avec une indication RX qui réentre Pause. La stratégie retenue casse cette arête : Pause retourne PENDING, permettant au callback externe de se terminer. Cela prouve l'absence de ce deadlock précis, pas l'absence universelle de deadlock dans tous les chemins du pilote.

**Halt et Restart**

`KvpHalt` ferme les admissions, draine le compteur, ferme la file, retire l'instance et attend ses pins, annule le timer puis détruit les ressources. Le contrat interdit Halt tant que des demandes d'envoi ou OID restent pendantes. Un envoi tardif refusé n'est pas compté dans `sends_active`, mais reste une demande NDIS jusqu'à sa complétion : ne pas injecter un Halt destructeur avant celle-ci pour annoncer une UAF Windows. [MiniportHaltEx](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nc-ndis-miniport_halt).

Un Halt artificiel depuis SendComplete pendant **Pausing** contredit la machine d'états documentée ; son blocage ne condamne pas l'algorithme. Le cas hors Pausing et la frontière exacte où NDIS considère la demande TX terminée restent à observer sur Windows ; ne pas généraliser une preuve de Pausing à tous les états. Après la notification de pause, considérer immédiatement le contexte comme destructible. Le test de mémoire empoisonnée vérifie cette discipline sans prétendre exécuter Halt.

L'annulation du timer périodique à PASSIVE utilise un flush de DPC documenté. Un callback de timer ne doit pas attendre le worker qui pourrait déclencher cette annulation. Le callback actuel ne le fait pas. [NdisCancelTimerObject](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nf-ndis-ndiscanceltimerobject). Le worker peut s'exécuter avant le retour du queueur ; son contrat garantit le contexte PASSIVE, pas un ordre de retour de Pause. [NdisQueueIoWorkItem](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nf-ndis-ndisqueueioworkitem).

`KvpRestart` préalloue le work item manquant avant réouverture, peut échouer sans ouvrir les données et conserve le refus lors du retrait surprise. Pause invalide l'epoch et la session ; Restart ne réadmet pas un ancien tuple. Une nouvelle admission exige une session/claim/bail courants. NDIS peut reprendre RX pendant Restart, mais l'application garde son propre gate fermé jusqu'à admission. [MiniportRestart](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nc-ndis-miniport_restart).

Les retours d'erreur « retain pin / leave pending » sont des quarantaines d'invariant, pas une stratégie normale de pause : un tel défaut peut laisser PnP bloqué. Il doit échouer la recette et produire une trace ; ne pas transformer un timeout en fausse complétion.

**Patch et tests exécutés**

Aucune modification du code pilote n'est justifiée par la seule inversion retour/complétion. Patch limité au banc `windows/driver/tests/trial_pause_late_send_review.{c,py}` et à la documentation de décision. Le nouveau mode `tracked-terminal-poison` utilise les fonctions DATA_TRIAL réellement extraites : ASan rend le contexte inaccessible dans PauseComplete alors que Pause n'a pas retourné ; il reste inaccessible jusqu'au retour des deux piles. Le nouveau selftest introduit un accès fautif uniquement dans la copie temporaire pour vérifier que le banc le détecte.

Commande exécutée depuis Windows, le 3 novembre 2026 :

```powershell
wsl.exe -d Ubuntu-26.04 -- python3 /mnt/c/Users/zhounsah/AppData/Local/KermariaVPN/BuildRuns/p10-realdata-trial-01/source/windows/driver/tests/trial_pause_late_send_review.py --selftest-terminal-guard
```

Résultat : code 0, compilation C utilisateur avec ASan/UBSan, cas tardif et complétion anticipée reproduits, nouveau test terminal réussi ; mutant refusé avec `use-after-poison`. SHA-256 de `ndis_skeleton.c` inchangé : `e5b38d0372ade743c80c363e20ba0f9f6faf46b46846b34fd98cf02e3d8fb315`. Il ne s'agit ni de WDK, ni d'un test de `KvpHalt` réel, ni d'une preuve d'admission active.

Tests à utiliser pour falsifier l'architecture lors d'une modification pertinente, sans relancer des campagnes équivalentes :

| Injection | Résultat nécessaire |
| --- | --- |
| Dernier TX pendant révocation, sentinelle encore présente | SUCCESS si tout a drainé ; zéro PauseComplete. |
| Dernier TX après décision PENDING, avant/après retour CPU | Exactement une complétion, purge préalable, aucune lecture après transfert terminal. Le nouveau test couvre le cas avant. |
| Deux derniers producteurs TX/RX concurrents | Une seule dette consommée ; aucune double libération ou complétion. |
| RX RESOURCES suspendu dans Indicate | Aucune complétion de pause avant retour et libération des références de l'indication. |
| Lien dernier, worker exécuté immédiatement | Aucune utilisation du contexte après queue/transfert ; aucune dépendance du timer envers le worker. |
| Restart après complétion, retrait surprise, échec de préallocation | Ancienne admission inutilisable ; échec fermé ; aucun travail d'une ancienne epoch réactivé. |
| Halt pendant envoi tardif | NDIS doit d'abord recevoir la complétion TX ; aucune invocation artificielle pendant Pausing. |

**Validation Windows minimale restante**

Le pilote ne reçoit aucun signal « NDIS vient de consommer le retour PENDING ». Une variable écrite dans l'épilogue, un worker, une barrière mémoire ou un délai ne peut fournir ce signal. Sans garantie explicite supplémentaire, seul un essai ciblé établit le comportement de la version NDIS visée ; un succès établit une qualification de cible, pas une règle universelle NDIS 6.x. Pour une garantie de support générale, obtenir une clarification Microsoft sur ce seul ordre.

Sur une VM jetable autorisée, avec paquet exact et rollback approuvés, conserver les protections existantes et les gates de données fermés. Si les protections empêchent le chargement, arrêter à cette limite. Ne pas utiliser le pilote installé historique comme preuve du DATA_TRIAL. Cette validation nécessitera un pilote chargé et éventuellement une instrumentation/build distincts, non réalisés ici.

1. Capturer build Windows/NDIS, hash SYS/PDB et paramètres de vérification. Utiliser KD ou une instrumentation LAB_ONLY à deux points contrôlés : après publication de la dette et après drainage du dernier producteur. Un simple breakpoint qui arrête tous les CPU ne force pas cet entrelacement.
2. Deux vCPU, une véritable entrée Pause venant de NDIS ; provoquer une dette avec une référence de test strictement réservée au cycle de vie, sans fabriquer un état Connected. Libérer cette référence sur l'autre CPU avant le retour de Pause. Si l'on utilise un TX, il doit venir d'un protocole de test passant par NDIS : appeler directement KvpSend ne suffit pas. Une injection instrumentée démontre le cycle de vie, pas le datapath.
3. Tracer dans un stockage indépendant de l'adaptateur : pause-id, epoch, CPU/IRQL, compteurs, décision, entrée/sortie PauseComplete, puis véritable retour observé côté appelant NDIS. Un log « return PENDING » avant l'instruction return ne prouve pas ce retour. Aucun rendez-vous bloquant sous spinlock ; aucune attente du worker dans la pile qu'il draine.
4. Observer une complétion unique acceptée, puis un vrai Restart et un vrai Halt séparément ; vérifier aucun UAF, blocage, callback après destruction ou ancien tuple réadmis. Si l'entrelacement n'est pas atteint, résultat INCONCLUSIF. Une erreur `0x7C` de transition exige l'état NDIS et la pile, pas seulement un code global. [Diagnostic BUGCODE_NDIS_DRIVER](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/bug-check-0x7c--bugcode-ndis-driver).

Arrêter cette recette dès que l'ordre ciblé et ses conséquences sont observés. Ne pas ajouter de QUIC ou de tunnel A/B à ce test. Pour RX actif, ajouter ensuite une seule indication RESOURCES réellement issue du pilote avec Pause concurrente ; un compteur artificiel ne couvre pas les callbacks réseau.

**Reprise immédiate KVL1 et données**

Remplacer le gate « prouver retour physique avant complétion » par « qualifier drainage, unicité, transfert terminal et acceptation NDIS sur la cible ». Le développement sous gates fermés peut reprendre sur le contrat existant [KVL1 ACK](../windows/driver/KVL1-ACK-RESERVATION-LAB.md), sans nouveau tour d'audit exploratoire.

Ordre exploitable : qualification ciblée ci-dessus ; commit atomique d'admission et ACK KVL0 lié au tuple ; renouvellement du propriétaire actif avec effets (actuellement refusé par RenewPrepared) ; révocation/drainage et recovery fence SCM ; ouverture coordonnée TX natif/TX_PULL/RX_PUSH/worker pour la même admission. Le simple remplacement de `tx_ready=FALSE` est interdit. ACK n'atteste ni visibilité du lien ni livraison distante. Ensuite, une trame réellement produite/reçue par Windows avec compteurs et trace de remise, puis ARP/ICMP A↔B. Ce dernier résultat seul permettra la conclusion réseau attendue de phase 10.
