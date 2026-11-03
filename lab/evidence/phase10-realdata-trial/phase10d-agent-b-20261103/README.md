# Phase 10D — audit pilote et IPC, sous-agent B

Date de vérification : 2026-11-03, autour de 19:09 UTC. Worktree initial propre,
branche `codex/p10d-agent-b-20261103`, base `b6e3ed45b4e33a339567405ba0a87ca081f5b0db`.
Le diff de `windows/driver` entre `572a00b` et cette base ne contient qu'une
modification de test : le code pilote audité correspond à la source `572a00b`.
Aucun code compilable, INF, binaire ou configuration pilote modifié ici.

## Constat dans la source

- `kvp_control_device_lab.c` enregistre le périphérique avec DACL
  `D:P(A;;GA;;;SY)` et n'autorise CREATE que pour un nom vide et un sujet
  autorisé. Chaque IOCTL connu contrôle à nouveau le sujet et la provenance
  du thread ; le handle seul ne transmet pas l'autorité. La DACL puis
  `KvpServiceIrpAllowedLab` sont deux filtres différents. Le contrôle du SID
  est effectivement appelé malgré le commentaire historique devenu périmé
  en tête de `kvp_service_auth_lab.c`.
- `KVB2` sélectionne LUID et génération et renvoie identité PnP et MAC après
  acquisition et contrôle de clôture ; `KVA1` prépare une session bornée ;
  `KPR1`/`KPH1` associent deux directions, bail, génération et epoch ;
  `KVL1` exige récupération, ressources et présences fraîches avant son ACK
  `KVL0` ; `KVK1` est contrôlé avant les effets TX/RX. Le noyau fait confiance
  aux attestations du service autorisé : il ne vérifie pas lui-même QUIC.
- `CLEANUP` ferme l'admission et engage le drainage ; `CLOSE` détache
  `FsContext` et attend le rundown. Pause invalide l'admission et maintient
  des références pour drainer les travaux ; Halt attend avant de libérer
  les ressources. Ces observations statiques ne prouvent pas l'ordonnancement
  Windows ni l'absence de deadlock en conditions NDIS réelles.
- RX est différé après complétion de l'IOCTL ; le worker contrôle de nouveau
  l'effet et le filtre OID. `KvpRxIndicateCopy` alloue copie, MDL et NBL,
  indique avec `NDIS_RECEIVE_FLAGS_RESOURCES`, puis les libère au retour de
  l'indication. Une réussite RX_PUSH signifie copie/staging et ne prouve ni
  indication effective ni livraison à Windows. Les références du worker et
  de l'adaptateur sont indispensables à ce contrat.
- Point ouvert : `trial_pause_link_test.py` reproduit avec scheduler fictif
  un `NdisMPauseComplete` avant le retour physique `PENDING` de `KvpPause`.
  Le test garde volontairement la mémoire vivante et ne démontre pas que NDIS
  accepte cet ordre, ni qu'un Halt réel se produit. Vérification du contrat et
  qualification NDIS nécessaires ; aucune correction spéculative appliquée.

## Diagnostic SID read-only

`windows/driver/tests/check-service-sid-readonly.ps1` compare les six
sous-autorités dans la source au SID calculé par `sc.exe showsid` sur RDC-07.
Code 0 : `S-1-5-80-2852719337-3089459185-2470710628-3527147677-3026622714`.
Le calcul ne prouve pas la présence ou l'activation de ce SID dans le jeton
effectif du service en VM, ni une ouverture IPC positive. Aucune lecture de
jeton, ouverture de périphérique, modification SCM ou accès VM par ce test.

## Tests locaux exécutés

Commandes depuis la racine du worktree : `wsl.exe --cd <racine> bash
windows/driver/tests/<nom>` pour les `.sh`, `python3` pour les `.py` ;
PowerShell `./windows/driver/tests/check-service-sid-readonly.ps1` pour le
SID. Les bancs C utilisent les stubs et ASan/UBSan configurés par leurs scripts.

| Banc | Code | Résultat et portée |
|---|---:|---|
| `test_models.sh` | 0 | 14 groupes C, files, NDIS, RX et cycle simulés |
| `security_trial_data_closed_test.sh` | 0 | DATA_TRIAL simulé : KPR1/KPH1, KVL0 et révocation, cas négatifs et CLEANUP |
| `security_control_rundown_close_test.sh` | 0 | rundown/CLEANUP simulé |
| `security_kva_concurrency_test.sh` | 0 | KVA concurrent KVR/KVX/CLEANUP simulé |
| `security_candidate_data_test.sh` | 0 | candidat, pas DATA_TRIAL ; TX/RX simulés |
| `security_owner_active_epoch_test.sh` | 0 | anciens stages/workers refusés après Pause/Restart simulé |
| `security_owner_lease_expiry_test.sh` | 0 | expiration et identité simulées |
| `trial_link_revoke_gap_test.sh` | 0 | révocation et timer simulés |
| `trial_pause_link_test.py` | 0 | diagnostic d'ordre de Pause avec scheduler fictif ; point ouvert ci-dessus |
| `adversarial_rx_ticket_test.py` | 0 | durée de vie et réentrance RX simulées |
| `ownership_rx_worker_test.sh` | 0 | worker immédiat/différé et pause simulés |
| `adversarial_rx_reentrant_control_test.sh` | 0 | réentrance CLEANUP/KVX fictive |
| `adversarial_identity_control_test.sh` | 0 | identité et collisions PnP simulées |
| `readiness_contract_trial_test.sh` | 0 | syntaxe KVL1 simulée |
| `check-service-sid-readonly.ps1` | 0 | comparaison SID Windows/source locale |
| `security_owner_pause_epoch_test.sh` avant mise à jour | 1 | assertion ancienne attend une acquisition après révocation ; refus actuel observé |
| `security_owner_pause_epoch_test.sh` après mise à jour | 0 | refus du worker, stage acquitté, owner et claim libérés dans le modèle |

L'échec initial de ce banc est conservé : son scénario attendait le comportement
ancien que `security_owner_active_epoch_test.sh` vérifie désormais comme
interdit. Dans `kvp_rx_retirement_lab.c`, l'adoption active impose
`require_active_session=1` ; après Stop/Restart le worker demande une session
active et est refusé. Le banc actualisé ne constitue pas une preuve NDIS réelle.

### Mise à jour du banc — 2026-11-03 vers 19:11 UTC

La source `KvpRxRetirementAdoptTransferred` impose une session active ;
`KvpRxRetirementWorkerAcquire` refuse sans claim de données actif. Un stage
conserve l'owner jusqu'à son `Commit` ou `Discard`, y compris après `Seal`.
Le test vérifie maintenant le refus après Stop/Restart, l'absence de worker
détenu, `SEALED` tant que le stage est en attente, le refus d'un autre claim,
puis `Discard`, le refus d'un deuxième `Discard`, `DONE` et une nouvelle
liaison réussie avec un contexte de fichier neuf. Le nettoyage et le retrait
du registre réussissent dans ce modèle avec ASan/UBSan ; cela ne démontre pas
l'absence générale de fuites en noyau.

Résultats : ancien banc code 1 à l'assertion de succès du worker ; premier
essai de correction code 1 car le test réutilisait un contexte ayant déjà
consommé son unique tentative de liaison ; après séparation des contextes,
`security_owner_pause_epoch_test.sh` code 0. `test_models.sh` code 0, 14
groupes, exécuté après la modification du banc. Les commandes sont celles
indiquées ci-dessus. Aucun code pilote runtime ni environnement VM modifié.

## Preuves réelles et limites

La preuve existante `../phase10d-observation-vm-20261103.json` date de
17:54:49 UTC : pilote Running, PnP OK, interface Disconnected, ouverture par
administrateur interactif refusée et service agent absent. Il s'agit d'une
observation antérieure, non renouvelée par cet audit. Pas de preuve positive
de SID service en VM, TX Windows, indication RX réelle, NBL sous NDIS,
connexion QUIC ni validation bout en bout. La compilation WDK/INF historique
reste attribuable à la source correspondante ; aucun nouveau build ni contrôle
INF n'a été exécuté ici. Aucune modification VM, aucun transfert et aucun
remplacement du SYS. Le transfert du paquet service antérieurement refusé
reste hors de cette mission et doit rester bloqué jusqu'à voie autorisée.
