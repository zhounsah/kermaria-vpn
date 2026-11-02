# DATA_TRIAL : fermeture des IOCTL de données

**Reprise ciblée du 3 novembre, après WDK intégré 8fab717 :** le service SID
est la frontière de confiance pour l'attestation QUIC/pompes. Le noyau n'a pas
à vérifier QUIC lui-même. Le [contrat cible ACK et réservation](KVL1-ACK-RESERVATION-LAB.md)
fixe un ACK proposé de 80 octets, non implémenté et non émis, ainsi que les
écarts concrets du propriétaire, du renouvellement/timer et de Pause. Le profil
actif reste KVL1 sortie zéro refusée, KVE1/KVE0 24→32, données fermées.

Le Stop de liaison DATA_TRIAL ferme désormais la session associée et son
propriétaire avant d'attendre les opérations du fichier, sous les verrous
liaison → registre → session → bail/propriétaire. La revendication exacte est
comparée et conservée jusqu'à la purge/retraite habituelle. Il n'attend pas les
effets du lien sous ces verrous et sa fin n'en prouve pas le drainage. Cette
fermeture vaut pour CLEANUP et CLOSE sans CLEANUP, via StopCandidate ; Stop
direct applique la même barrière. Un seul nouveau scénario ciblé reproduit la
fenêtre antérieure et vérifie que les effets déjà réservés restent comptés.

Dans `KvpControlDispatch`, après la vérification du SID et l'acquisition de l'opération sur le fichier, la branche `KVP_LAB_REALDATA_TRIAL` refuse systématiquement `KVP_IOCTL_TX_PULL_LAB` et `KVP_IOCTL_RX_PUSH_LAB`. `KVA1` et le drapeau `candidate_data_ready` ne constituent pas une attestation de disponibilité. Les variantes standard et candidat normal gardent leurs chemins antérieurs. Ce garde ne modifie pas le comportement TX interne de `KvpSend` et ne démontre pas le drainage des NBL.

Le garde est volontairement sans option de contournement. Le test `tests/security_trial_data_closed_test.sh` compile le dispatch avec les trois drapeaux du trial et vérifie, avec doubles NDIS, le refus des deux IOCTL après un KVA1 réussi ; il vérifie aussi l'absence de retrait de la file et d'indication RX. Ce test n'est pas une preuve noyau Windows.

Le même refus couvre désormais l'entrée TX native `KvpSend` en DATA_TRIAL :
une réservation KVA1 et un resolver de ressources positif ne permettent pas de
publier des copies TX ni de compléter un NBL avec succès. Les NBL sont rejetés
et complétés par le chemin existant. Un instantané de ressources ne prouve ni
la readiness authentifiée ni un consommateur TX. Le resolver reste utilisable
comme contrôle de durée de vie interne, sans permission de données.

La régression d'horloge détectée entre l'inspection du bail et la réservation
révoque maintenant aussi la publication et le propriétaire du lien, en gardant
la référence de rundown déjà acquise. Elle ne tente pas de reprendre une
référence après passage à REVOKED : un drainage concurrent peut déjà avoir
fermé les nouvelles acquisitions. `StopByInstance` invalide le propriétaire
sous le verrou du registre avant d'effacer la session exacte publiée ; un
`Revoke` ultérieur ne pourrait plus la retrouver. Le bail est scellé avant le
retour de Stop, sous la réservation temporaire de session existante.

Le banc `tests/trial_admission_invariants_test.py` lie les sources réelles de
session, bail, file, registre, OID, resolver et propriétaire, ainsi que le corps
extrait sans modification de `KvpSend`, à des doublures NDIS. Il couvre le TX
sans readiness, la régression d'horloge, Stop, la concurrence lecture de
readiness/Stop et la fermeture du rundown pendant une invalidation d'horloge.
L'état actif du propriétaire est injecté uniquement pour tester sa révocation,
sans indication Connected. Ces corrections ne constituent pas une admission
atomique opérationnelle session/epoch/bail : les gardes KVL1, Admit et données
restent fermées, sans nouvel ACK. Preuve :
`lab/evidence/phase10-realdata-trial/ndis-integration-03.md`.

### Reprise depuis 3fd7b36 : observation et invalidation terminale communes

KVE1 et le matching KVL1 utilisent maintenant la même observation protégée par
les verrous liaison → registre → session → bail, avec les réservations existantes
de fichier, session et instance. L'epoch et la deadline de KVE0 proviennent de
cette observation commune. Ce partage retire la duplication des contrôles KVE1 ;
il n'ajoute aucune permission de données.

Si le bail de la session exacte est expiré, régresse, dérive d'identité ou est
déjà scellé, le matching ferme maintenant aussi la phase de session, sa
publication et son propriétaire avant de relâcher les verrous extérieurs. La
barrière de révocation est conservée. Ce chemin ne reprend aucun rundown, ne
récursive aucun verrou du registre et n'appelle aucune indication NDIS.
Un mauvais nonce sur un bail vivant ou un mauvais epoch refuse la requête sans
révoquer la session courante. Une réservation antérieure reste nécessaire au
drainage ; un effet RX déjà admis conserve sa référence jusqu'à son retour.

Cette fermeture ne fournit pas une admission atomique pour les effets : le
propriétaire et les producteurs n'ont toujours pas de transaction commune avec
une readiness authentifiée. La vérification KVL1 n'atteste pas l'identifiant
KVP3 reçu ni l'exécution continue des pompes. L'ordre de durée de vie autour
d'un `NdisMPauseComplete` concurrent du retour physique PENDING reste à justifier.
Le refus Admit/data reste inconditionnel ; aucun ACK de succès n'est défini.

Contrat binaire conservé pour le chantier client, sans dépendre d'une ouverture :

| Message | Offsets et tailles en octets |
| --- | --- |
| KVE1, entrée exacte 24 | 0..3 ASCII `KVE1`, 4 version 1, 5..7 zéros, 8..23 nonce opaque de 16 octets. |
| KVE0, 32 octets rendus | 0..3 ASCII `KVE0`, 4 version 1, 5..7 zéros, 8..15 epoch u64 LE, 16..23 génération PnP u64 LE, 24..31 deadline u64 LE en ticks de 100 ns d'horloge d'interruption. Capacité de sortie au moins 32 ; Information=32 au succès. |
| KVL1, entrée exacte 72 | 0..3 ASCII `KVL1`, 4 version 1, 5..7 zéros ; LUID u64 LE à 8 ; génération PnP u64 LE à 16 ; epoch u64 LE à 24 ; nonce opaque de 16 octets à 32 ; ID KVP3 opaque de 16 octets à 48 ; flags u32 LE exactement 7 à 64 ; u32 réservé nul à 68. |
| KVL1, sortie | Capacité exigée zéro, aucun ACK, Information=0 ; syntaxe valide refusée avec STATUS_ACCESS_DENIED. Les identifiants et sélecteurs doivent être non nuls ; syntaxe invalide après authentification : STATUS_INVALID_PARAMETER. |

Les IOCTL restent `METHOD_BUFFERED`, fonctions `0x809` pour KVL1 avec
`FILE_WRITE_DATA`, `0x80A` pour KVE1 avec `FILE_READ_DATA | FILE_WRITE_DATA`.
Les octets opaques ne sont pas des entiers et ne subissent aucune conversion
d'endianness. LUID et génération restent des sélecteurs, sans valeur de preuve
QUIC. Un succès KVE0, même versionné, reste un instantané et ne doit jamais être
traité comme l'ACK d'admission manquant.

## Prototype de propriétaire de lien isolé

`ndis_link_owner_trial_lab.c` est compilé uniquement dans le projet DATA_TRIAL et instancié par le miniport ; le dispatch ne lui transmet aucune admission. Son timer NDIS périodique relit le temps d'interruption et sérialise les indications dans son callback. Un renouvellement vérifie l'epoch et l'échéance précédente. `Stop` est réversible par `Restart` si aucune indication n'est en cours ; le retrait est terminal. `Destroy` suppose les autres appels déjà drainés et annule le timer à PASSIVE_LEVEL avant de libérer le contexte. L'annulation périodique attend les DPC selon [Microsoft](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nf-ndis-ndiscanceltimerobject). Le déclenchement reste soumis à l'ordonnancement Windows, sans garantie d'indication exactement à l'échéance.

La pause DATA_TRIAL prend désormais une référence dans le compteur de travaux, ferme le propriétaire et la conserve jusqu'au retour des indications et, si nécessaire, à l'indication Disconnected. Lorsque le lien est le dernier travail, un work item préalloué appelle `NdisMPauseComplete` hors de la pile du timer ; si les envois ou RX finissent en dernier, leur chemin existant complète la pause. Restart recrée le work item consommé avant de reprendre. Le branchement et les courses sont testés avec des doubles, pas sous NDIS réel. `KvpLinkOwnerTrialAdmit` refuse toujours toute admission : le contrat n'est pas lié au bail/session réel ni aux pompes, et les appels externes doivent être exclus avant Destroy. Les IOCTL de données demeurent fermés.

## Proposition KVL1 : syntaxe seulement

`kvp_readiness_contract_trial_lab.c` valide une proposition de message fixe de 72 octets, entiers little-endian : `KVL1` et version 1 aux offsets 0..7 ; LUID à 8, génération PnP à 16 et epoch de disponibilité à 24 (8 octets chacun) ; nonce du bail à 32 et identifiant de session KVP3 à 48 (16 octets chacun) ; drapeaux à 64 (4 octets : bits 0 QUIC, 1 TX, 2 RX, tous obligatoires) ; quatre octets réservés nuls à 68. Les champs de sélection et identifiants doivent être non nuls, tous les autres bits sont refusés. Entrée et sortie du parseur doivent être des mémoires distinctes et stables.

Le parseur ne prouve ni QUIC ni l'activité des pompes : ces drapeaux sont des assertions du service. Le dispatch DATA_TRIAL reconnaît `KVP_IOCTL_READINESS_V1_TRIAL_LAB` (fonction `0x809`, `METHOD_BUFFERED`, `FILE_WRITE_DATA`) avec sortie de longueur zéro. Il contrôle le SID et la liaison FILE_OBJECT, acquiert les réservations du fichier, de la session publiée et de l'instance PnP, et compare LUID, génération PnP et nonce au bail courant. Sous le verrou du registre, il compare l'epoch demandé à l'epoch candidat de l'instance et vérifie sa publication et sa session ; cette observation ponctuelle n'est pas une autorisation pour un effet ultérieur. Cet epoch n'est pas encore lié au propriétaire de lien. L'identifiant KVP3 n'est pas relié à un état vérifié ; aucune preuve indépendante des pompes ou de QUIC n'est établie. Une requête bien formée est donc systématiquement refusée avec `STATUS_ACCESS_DENIED`, même si les valeurs comparées correspondent. Une requête mal formée est refusée avec `STATUS_INVALID_PARAMETER` après authentification. Aucun accusé de readiness n'est émis et aucun champ reçu ne peut lever la garde actuelle.

`KvpDataCandidateMatchReadinessTrial` regroupe désormais les vérifications de liaison, publication, epoch, session et bail sous les verrous liaison → registre → session → bail, en conservant les références acquises par l'appelant. Il refuse aussi une liaison fermée, une session dépubliée, une génération ou un nonce périmés et un bail expiré. La date de fin renvoyée est un instantané : après libération des verrous, une révocation ou l'écoulement du temps peuvent l'invalider. La fonction n'autorise aucun effet, ne vérifie pas l'identifiant KVP3 et ne démontre pas les pompes ; il faut une liaison atomique avec le propriétaire et les producteurs avant toute ouverture.

La dépublication de la session courante appelle maintenant `KvpDriverTrialSessionRevoked` sous le verrou du registre et invalide le propriétaire de l'adaptateur avant d'effacer `candidate_session`. La correspondance exacte avec la session encore publiée protège ce chemin contre une révocation tardive d'une session différente. Le banc `trial_link_revoke_gap_test.sh` utilise le code réel de la session et du propriétaire, avec état actif injecté et NDIS simulé : la révocation désactive le lien puis le callback timer simulé indique Disconnected. Ce test n'active pas `Admit`.

En DATA_TRIAL, KVX1 ne renvoie maintenant `STATUS_SUCCESS` que si la session et les files ont été drainées et qu'un contrôle du propriétaire, sous référence PnP, observe le lien inactif et déconnecté, sans indication en cours. Si le timer n'a pas terminé `Disconnected`, la réponse est `STATUS_DEVICE_BUSY` ; une répétition du même nonce peut obtenir le succès après drainage. Si l'instance n'est plus publiée, le code refuse également l'ACK : l'absence ne prouve pas que Halt a terminé. `CLEANUP` ne fournit pas cet accusé et son ordre de retour reste à qualifier séparément.

Le contrôle de lien reste un instantané : sa sûreté suppose qu'aucune nouvelle admission ne survienne entre cette observation et l'ACK. Cette condition est assurée aujourd'hui par le refus inconditionnel de `Admit`, pas par une liaison complète à une génération de session. De plus, l'échéance du propriétaire n'est pas liée au bail, et les effets déjà admis ne sont pas qualifiés sous Windows. Il serait incorrect d'ajouter une option qui ouvre ces effets avant un protocole de liaison session/epoch/bail, une exclusion des nouvelles admissions et un drainage de révocation. L'option d'activation du datapath n'est donc pas fournie ; le build DATA_TRIAL existant reste fermé.

`KVP_IOCTL_READINESS_QUERY_V1_TRIAL_LAB` (fonction `0x80A`, `METHOD_BUFFERED`, accès lecture et écriture) expose un instantané candidat, pas un accusé de readiness. Entrée exacte 24 octets : `KVE1`, version 1 et trois zéros, puis nonce du bail sur 16 octets. Sortie d'au moins 32 octets : `KVE0`, version 1 et trois zéros, puis epoch candidat, génération PnP et échéance du bail en unités de 100 ns d'horloge d'interruption, chacun sur 8 octets little-endian. Une réussite indique `IoStatus.Information=32`. SID, handle, nonce, bail, session et instance sont contrôlés avec leurs réservations ; une révocation ou Pause peut invalider l'instantané immédiatement après. Le client ne doit pas interpréter une réussite comme un état Connected ni comme une permission de données. La combinaison de cette lecture et de KVL1 reste fermée tant que la liaison au propriétaire, aux pompes et à l'admission authentifiée ne garantit pas les invalidations atomiques.

Le drainage d'indication utilise `KvpLinkOwnerTrialBeginPause` et un callback sans attente sous spinlock. Le callback est appelé après le retour des indications, et la complétion NDIS différée n'attend pas le DPC qui l'a demandée. Les tests `link_owner_trial_test.sh` et `trial_pause_link_test.py` vérifient séparément le propriétaire et les fonctions de Pause extraites ; ils ne prouvent pas leur comportement conjoint dans un noyau Windows. La durée de vie des futurs appels IOCTL vers le propriétaire, les scénarios de réentrance réels et la qualification Driver Verifier restent ouverts. `Admit` reste inconditionnellement fermé.

### Ordre de retour de Pause non qualifié

`KvpPause` décide `PENDING` sous `send_lock`, libère ce verrou, puis retourne. Un dernier travail peut entre-temps demander `NdisMPauseComplete` ; le work item peut lui aussi s'exécuter avant le retour de `KvpPause`. Le banc `adversarial_async_pause_test.py` provoque explicitement cet ordre avec des doubles, mais ne démontre pas que NDIS l'accepte. La documentation Microsoft de [NdisMPauseComplete](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nf-ndis-ndismpausecomplete) impose une complétion pour une pause retournée `PENDING` ; la page ne spécifie pas explicitement l'ordre dans cette course. Reporter la complétion à un autre thread ou lui ajouter un délai ne prouve pas que `MiniportPause` a effectivement retourné. Aucune barrière de retour côté NDIS n'a été identifiée ici.

Microsoft indique que les opérations PnP telles que Halt et Restart ne sont pas initiées durant l'état Pausing ([MiniportPause](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nc-ndis-miniport_pause)), et que l'événement surprise précède Halt ([MiniportDevicePnPEventNotify](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nc-ndis-miniport_device_pnp_event_notify)). Ces descriptions ne qualifient pas la course de complétion avant retour ni la durée de vie de tous les callbacks lors du retrait. Cette hypothèse reste ouverte jusqu'à clarification du contrat ou preuve adaptée ; aucun test de doubles ne vaut qualification Windows. Ne pas ouvrir `Admit` ni la garde de données sur ce fondement.

## Raccordement futur, avant retrait du refus

1. Le propriétaire et son timer sont initialisés dans `ndis_skeleton.c` avant publication PnP. Il reste à lier l'état à l'instance PnP, à l'epoch de `KvpLinkAdmission`, à la session publiée et au bail noyau courant. Le handle de fichier et le SID ne prouvent pas la politique distante : le service devra attester explicitement l'admission KVP3 et les deux pompes pour cette même génération.
2. Dans `KvpControlDispatch` et son futur gestionnaire d'IOCTL versionné, maintenir une référence valide sur l'instance et la session, puis vérifier de façon sérialisée le bail, l'epoch, les ressources et les deux pompes. L'état de validation doit rester lié à cette génération jusqu'à la décision et à l'indication NDIS ; une simple lecture de `KvpLinkAdmissionIsReady` ne suffit pas. Le code IOCTL, son format et son accusé devront être convenus avec le chantier C avant utilisation.
3. Armer la minuterie sur l'échéance effective du bail ; lors d'un renouvellement, sérialiser le changement d'échéance avec l'ancien callback et rejeter tout callback portant une génération ou une échéance périmée. À l'échéance sans trafic, fermer d'abord l'admission et déclencher `Disconnected`, même sans IOCTL ultérieur. La conception doit fixer l'ordre des indications `Connected` et `Disconnected`, sans appeler NDIS sous un spinlock et sans laisser une indication antérieure rétablir le lien.
4. Raccorder la même invalidation à `KVX1`, `CLEANUP`, perte du service ou des pompes, `KvpPause`, `KvpDevicePnpEvent` et `KvpHalt`. Avant `KvpResourcesDestroy` et la libération du contexte, annuler puis drainer minuterie, callbacks, indications et références d'adaptateur ; traiter séparément les cas d'appel réentrant afin qu'un callback ne s'attende pas lui-même. Le mécanisme exact, son IRQL et l'ordre des verrous restent à concevoir et valider.
5. Retirer le refus dans `KvpControlDispatch` seulement après tests ciblés des courses expiration/renouvellement, reconnexion ancienne génération, indication/retrait et Pause/Halt, compilation WDK de la source exacte, puis qualification Windows autorisée séparément. Aucun test simulé ne suffit à qualifier le comportement du noyau ou à autoriser l'installation.
