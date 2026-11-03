# Phase 10D — audit B, continuation depuis da6f9d8

Contrôles locaux le 3 novembre 2026 vers 20:37 UTC. Branche
`codex/p10d-cont-b-da6f9d8`, base propre `da6f9d8e73a728e9de99aaf43052baf8addd6e0b`.
Ce lot ajoute exclusivement un banc de test et ce rapport : aucun code
exécutable du pilote ni INF n'a changé. Le build EWDK Debug/Release et les
contrôles INF historiques restent attribués à la source `572a00b` ; ils ne
constituent pas une nouvelle compilation dans ce lot.

## Audit et risque ciblé

Le périphérique de contrôle utilise la DACL SYSTEM et `KvpServiceIrpAllowedLab`
vérifie le SID du service, le thread et le processus à CREATE et aux IOCTL
contrôlés. Cette vérification statique ne démontre pas que le SID est actif
dans le jeton du service en VM. KVB2 lie l'identité à un FILE_OBJECT ; les
réservations, présences et KVL0 précèdent les effets de données. CLEANUP
révoque et draine ; Pause/Restart invalide l'époque précédente. L'exactitude
de ces cycles sous NDIS réel reste à qualifier.

En TX, le producteur copie les NET_BUFFER dans une file bornée avant la
complétion NDIS ; TX_PULL récupère une copie correspondant au tuple et numéro
courants. Un ancien élément en tête provoque une purge et incrémente l'époque
de la file : une copie encore en préparation ne doit pas être publiée après
cette purge. Le nouveau `windows/driver/tests/trial_queue_epoch_test.sh`
exécute la vraie implémentation de file avec des stubs NDIS : lecture trop
courte non consommatrice, ancienne trame en tête, seconde ancienne copie
bloquée dans `NdisGetDataBuffer`, purge par un tuple courant, publication
d'une nouvelle trame, puis rejet de l'ancienne copie et lecture de la nouvelle.
Il vérifie aussi compte et drainage des stages. La synchronisation du banc
impose cet ordre ; elle ne démontre pas l'ordonnancement de Windows ni le
transport QUIC. Aucun défaut source n'a été démontré par ce scénario.

En RX, un succès RX_PUSH confirme le staging et non la livraison. Le worker
réévalue l'admission puis `KvpRxIndicateCopy` crée copie non paginée, MDL et
NBL ; l'indication porte `NDIS_RECEIVE_FLAGS_RESOURCES` et les ressources sont
libérées après son retour. L'indication et le cycle de vie NBL n'ont pas été
observés sous NDIS dans cette campagne. L'ordre PauseComplete/PENDING observé
sur ordonnanceur fictif dans les preuves précédentes reste ouvert ; aucune
conclusion sur l'acceptation de cet ordre par Windows ne peut en être déduite.

## Exécutions

Depuis la racine, chaque commande utilise `wsl.exe --cd <worktree> bash
windows/driver/tests/<banc>`. Le compilateur C des scripts utilise ASan/UBSan.

| Banc | Code | Périmètre |
| --- | ---: | --- |
| `trial_queue_epoch_test.sh` | 0 | Nouvelle course de file TX, stubs NDIS |
| `security_trial_data_closed_test.sh` | 0 | KPR1/KPH1/KVL0, rejets, révocation et CLEANUP simulés |
| `security_owner_pause_epoch_test.sh` | 0 | Worker périmé, stage et claim après Pause/Restart simulés |
| `security_control_rundown_close_test.sh` | 0 | CLEANUP/rundown simulés |

Le premier essai de compilation du nouveau banc a rendu 1 : les stubs génériques
ne définissaient pas `BOOLEAN`, `EX_RUNDOWN_REF` ni `FALSE` requis par les
en-têtes DATA_TRIAL. Le script définit ces seuls types factices pour ce banc ;
la compilation et l'exécution corrigées rendent 0. Ces types ne modélisent
pas l'ABI WDK. `git diff --check` a rendu 0.

## Preuve réelle et limites

La dernière preuve VM citée dans `docs/PHASE10D_RESULTATS.md` est antérieure à
ce lot : SYS chargé, PnP OK, interface Disconnected, administrateur refusé et
agent absent. Elle n'a pas été réexécutée ici. L'ouverture positive sous le
SID SCM, TX Windows, RX indiqué et reçu par Windows, ainsi que la composition
NDIS ↔ service ↔ QUIC restent non prouvés. Aucun accès VM, transfert, installation,
remplacement de pilote, nouveau build WDK ou changement de sécurité. Le refus
antérieur du transfert du paquet reste à traiter par une voie autorisée ; il
n'a pas été retenté. **Phase 10D non terminée.**
