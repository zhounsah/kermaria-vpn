# Agent A — intégration NDIS 03, LAB_ONLY

Les sections initiales ci-dessous décrivent la livraison `3fd7b36`. La reprise
depuis ce commit, son nouveau correctif et ses validations sont consignés à la
fin du fichier ; leurs empreintes remplacent celles de la livraison initiale
pour les fichiers modifiés.

## Livraison et décision

Base exacte vérifiée : `6a35d71406a9511b70accb9ae7cfca287fe1d1f4`,
référence initiale `lab/p10-realdata-trial-01`. Nouveau worktree créé avant
édition à `C:\Users\zhounsah\AppData\Local\KermariaVPN\BuildRuns\p10-final-ndis-03\source`,
nouvelle branche `p10-final-ndis-03`. Aucun changement de branche dans le
worktree principal ; aucun fichier client ni `docs/ETAT_IMPLEMENTATION.md`
modifié. Toutes les modifications sont dans `windows/driver/**` et ce fichier
neuf. Aucun accès aux VM, build EWDK, signature, installation, chargement ou
changement réseau. La campagne QUIC synthétique nettoyée n'a pas été relancée.

**Trois défauts de code corrigés et cinq scénarios nouveaux vérifiés. Le contrat
d'admission opérationnelle complet reste non prouvé : KVL1, Admit, TX_PULL et
RX_PUSH demeurent fermés en DATA_TRIAL. Aucun Connected ni nouvel ACK.** Le
refus couvre désormais aussi le TX natif `KvpSend`. Les tests utilisateur avec
doublures ne constituent ni une qualification NDIS Windows ni un tunnel.

Documents consultés : `AGENTS.md`, `backlog/LOTS_CODEX.md`, les passages actuels
de `docs/REPRISE_AGENT_PHASE10.md`, `docs/PHASE10-NDIS-QUALIFICATION-PLAN.md`,
`windows/driver/DATA-TRIAL-READINESS-LAB.md`,
`windows/driver/DATA-TRIAL-REVOCATION-LAB.md`,
`windows/driver/PAUSE-CANDIDAT-LAB.md` et la revue `ndis-review-02.md`.
Les commits et références Git réels ont été contrôlés ; les fichiers RX non
suivis du worktree principal sont restés hors périmètre.

## Défauts étayés et correctifs

### 1. TX natif ouvert malgré la fermeture des IOCTL DATA_TRIAL

Sur la base, KVA1 peut publier la session candidate. Le resolver DATA_TRIAL
fournit alors une vue de ressources si l'instance et la session sont courantes.
`KvpSend` utilisait cette vue et `!stopping && !removed` pour autoriser les
copies TX ; une file pouvait ainsi accepter les NB et retourner SUCCESS sans
admission KVL1, readiness authentifiée ni consommateur TX opérationnel. La
fermeture des seuls IOCTL ne couvre pas cette entrée depuis la pile Windows.

Correction dans `ndis_skeleton.c` : le point de décision TX conserve
`tx_ready=FALSE` sous DATA_TRIAL. Les autres configurations gardent leur
décision précédente. Aucune option ne contourne ce refus. La chaîne NBL est
rejetée puis complétée par le chemin existant ; aucune copie n'est publiée.
La réservation session/PnP reste libérée avant SendComplete. Le resolver
reste un instantané de ressources interne, sans permission d'effet.

Le nouveau scénario `tx` lie le vrai KVA1/session, le vrai resolver, la vraie
file, les vrais compteurs OID et le corps extrait de `KvpSend`. Avec deux NBL,
il vérifie deux statuts PAUSED, une complétion de chaîne, zéro copie en file,
deux rejets OID et zéro travail restant. La propriété attendue échouait sur la
base, avec arrêt d'assertion, retour subprocess `-6` ; elle passe après correctif.

### 2. Régression d'horloge : publication et lien laissés derrière le bail scellé

Dans `KvpSessionStateReserve`, une régression entre l'inspection du bail et le
second échantillon passait la phase à REVOKED mais appelait uniquement
`KvpSessionLeaseRevoke`. La session publiée et le propriétaire de lien
n'étaient pas invalidés par ce chemin. Le scénario `rollback` force les valeurs
100 puis 99 ; l'assertion sur dépublication/barrière échouait sur la base.

Correction dans `kvp_session_state_lab.c` : facteur interne
`KvpSessionStateRevokeReserved`, également utilisé par l'API publique de
révocation, pour dépublier et sceller sous la référence de rundown déjà détenue.
Une simple substitution par l'API publique serait insuffisante : après le
passage à REVOKED, un drain concurrent peut fermer les nouvelles acquisitions.
Le nouveau scénario `rollback-drain` ferme précisément ce rundown avant de
laisser l'invalidation continuer. Une correction intermédiaire utilisant
l'API publique échouait avec un bail encore actif ; la version finale termine
l'invalidation avant de libérer sa réservation. Le drainage attend cette fin.

### 3. Stop effaçait la session avant que Revoke puisse invalider son propriétaire

`KvpDataCandidateStopByInstance` fermait l'epoch, posait la barrière et effaçait
`candidate_session`, mais n'appelait pas le pont de révocation du propriétaire.
Un Revoke ultérieur ne retrouvait donc plus cette session publiée. Les callbacks
miniport actuels ferment par ailleurs le propriétaire ; cela ne rendait pas le
contrat interne Stop autonome et cohérent avec Unpublish.

Correction : sous le verrou du registre, lorsque la session exacte est encore
publiée, notifier `KvpDriverTrialSessionRevoked` avant de l'effacer. Le callback
est non bloquant et ne produit aucune indication NDIS sous ce verrou. La phase
est révoquée et le bail scellé avant le retour de Stop, avec le rundown existant.
Les scénarios `stop` et `match-stop` échouaient sur la base faute de révocation
du propriétaire ; ils passent après correctif. `match-stop` suspend le matching
avec ses verrous et réservations réels, lance Stop sur un autre thread, puis
vérifie l'invalidation et le refus de l'epoch ancien après Resume. Aucun délai
arbitraire n'est utilisé pour établir cet ordre.

## Contrat communiqué au chantier client

| Message | Contrat conservé | État de sécurité |
| --- | --- | --- |
| KVE1 → KVE0 | entrée exacte 24 octets, sortie 32 octets ; entiers little-endian | Instantané périssable uniquement ; aucune permission de données. |
| KVL1 | entrée exacte 72 octets, sortie de longueur zéro ; champs existants inchangés | Requête bien formée refusée avec ACCESS_DENIED ; drapeaux et identifiant KVP3 déclaratifs. |
| ACK de readiness | Aucun message défini ou ajouté | Aucun client ne peut en déduire une readiness acquise. |
| Admit | Fonction existante renvoyant toujours zéro | Aucun appelant miniport n'admet le lien. |
| TX_PULL / RX_PUSH | IOCTL existants inchangés | Refus inconditionnel DATA_TRIAL après contrôle du demandeur et réservation du fichier. |
| KvpSend | Complétion de rejet existante | Aucun SUCCESS de mise en file DATA_TRIAL sans readiness prouvée. |

Les corrections ne lient pas encore la deadline du propriétaire à celle du
bail et ne créent pas une transaction complète session/epoch/bail/pompes. Le
matching KVL1 et KVE1 restent des observations. Les états actifs injectés par
les tests servent uniquement à contrôler l'invalidation de ce qui resterait
sinon inaccessible ; ils ne constituent pas une ouverture d'Admit.

## Ownership, PauseComplete, Halt et CLEANUP

| Chemin examiné | Constat de source et limite |
| --- | --- |
| TX NBL | `KvpSend` complète la chaîne sans retenir ses NBL. Le module de file conserve des copies bornées. Le nouveau refus DATA_TRIAL évite de déclarer la mise en file réussie sans readiness. Une mise en file n'est pas une livraison QUIC ; les compteurs de remise au service restent distincts. |
| RX NBL | `KvpRxIndicateCopy` alloue copie, MDL et NBL, utilise RESOURCES, puis les libère après retour de l'indication. Le worker garde le ticket PnP et l'effet de lien jusqu'au retour. La retraite du worker précède la complétion de Pause. IOCTL DATA_TRIAL toujours fermé. |
| Pause | Sentinelle et référence du propriétaire empêchent une décision de drainage pendant la préparation. Le dernier travail purge et produit une unique complétion selon les tests à doublures. Cela ne prouve pas l'ordre physique de retour PENDING sous Windows. |
| TX tardif | Les nouveaux sends pendant Pausing doivent être rejetés. Le diagnostic antérieur n'établit pas une UAF Windows : forcer Halt avec un send/OID outstanding contredirait les préconditions NDIS. Aucun changement du compteur de ces rejets sur cette seule hypothèse. |
| Halt | Ferme l'admission, draine les travaux suivis, ferme la file, retire et draine l'instance, annule le timer puis détruit les ressources. Le compteur ne constitue pas à lui seul un inventaire de toutes les piles callbacks ; les préconditions NDIS et les réservations sont nécessaires. Aucun Halt réel exécuté. |
| CLEANUP / CLOSE | Ferme la liaison et attend ses opérations, révoque/draine la session, purge et scelle la retraite RX. Le retour CLEANUP n'est pas un ACK de lien drainé. CLOSE conserve la barrière si le lien/RX ne sont pas prouvés drainés ; le test KVL1/CLEANUP et les régressions session passent avec doubles. Réentrée Windows complète non qualifiée. |

Contrats Microsoft Learn relus pendant cette intervention :

- [MiniportPause](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nc-ndis-miniport_pause) : drainage des sends/RX, rejet des nouveaux sends, pas de Halt/PnP pendant Pausing.
- [NdisMPauseComplete](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nf-ndis-ndismpausecomplete) : complétion après drainage d'une pause retournant PENDING. La page ne précise pas explicitement la course avec le retour physique du callback. Un work item, un délai ou un drapeau posé avant return n'apporte pas cette preuve. **Ce point reste ouvert ; gate fermé.**
- [MiniportHaltEx](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nc-ndis-miniport_halt) : pas d'OID/send outstanding à Halt, pas de nouvelles requêtes ensuite, callback à PASSIVE_LEVEL.
- [NdisCancelTimerObject](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nf-ndis-ndiscanceltimerobject) : annulation périodique à PASSIVE_LEVEL avec drainage DPC ; ne remplace pas le rundown des autres appelants.
- [Indication RX](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nf-ndis-ndismindicatereceivenetbufferlists) et [SendComplete](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nf-ndis-ndismsendnetbufferlistscomplete) : retour d'ownership RX sous RESOURCES après retour de l'appel ; retour de la chaîne TX à la complétion.

## Exécutions observées

Environnement local WSL `Ubuntu-26.04`, GCC `15.2.0`, Python `3.14.4`.
Compilation utilisateur `-Wall -Wextra -Werror`, pthread et ASan/UBSan pour
les bancs C. Les hooks sont exclusivement dans les doublures du test ; le
miniport ne contient aucun hook de synchronisation ajouté.

Commande nouvelle, depuis la racine du nouveau worktree sous WSL :

```sh
python3 windows/driver/tests/trial_admission_invariants_test.py
```

Résultats finaux : `tx=0`, `rollback=0`, `stop=0`, `match-stop=0`,
`rollback-drain=0`, script global `0`. Aucun diagnostic ASan/UBSan sur la
version finale. Sur la base avant correctifs : les quatre premiers scénarios
échouaient par assertion, retour subprocess `-6`. Le cinquième a aussi rejeté
la correction intermédiaire à réacquisition de rundown ; il valide la prise
en charge finale sous référence existante.

Les 21 points d'entrée suivants ont chacun terminé à zéro sur les sources
finales. Les 14 modèles de `test_models.sh` ont tous terminé à zéro. Tableau
de transcription des sorties observées, sans revendication de logs noyau :

| Commande sous `windows/driver/tests/` | Résultat |
| --- | --- |
| `sh test_models.sh` | 0, 14 modèles C |
| `sh ownership_session_state_test.sh` | 0 |
| `sh ownership_session_drain_test.sh` | 0 |
| `sh adversarial_lease_test.sh` | 0 |
| `sh adversarial_session_kernel_test.sh` | 0 |
| `sh security_trial_data_closed_test.sh` | 0, dont KVL1 concurrent CLEANUP et refus TX_PULL/RX_PUSH après KVA1 |
| `sh security_candidate_data_test.sh` | 0 |
| `sh ownership_session_ioctl_test.sh` | 0 |
| `sh adversarial_lease_ioctl_test.sh` | 0 |
| `sh readiness_contract_trial_test.sh` | 0 |
| `python3 trial_admission_invariants_test.py` | 0, cinq scénarios nouveaux |
| `sh trial_link_revoke_gap_test.sh` | 0 |
| `sh link_owner_trial_test.sh` | 0 |
| `python3 adversarial_candidate_tx_test.py` | 0, trois variantes, dont réentrée Pause simulée |
| `python3 adversarial_rx_ticket_test.py` | 0 |
| `python3 ownership_rx_pipeline_test.py` | 0 |
| `sh ownership_rx_worker_test.sh` | 0 |
| `python3 trial_pause_link_test.py` | 0, complétion différée simulée, pas une barrière de retour Windows |
| `python3 link_guard_wiring_test.py` | 0 |
| `python3 link_owner_wiring_test.py` | 0 |
| `sh trial_build_flags_guard_test.sh` | 0 |

SHA-256 des sources exécutées, avant commit :

| Fichier | SHA-256 |
| --- | --- |
| `windows/driver/ndis_skeleton.c` | `5188DBAFDA6161DBB9F36FA7626797343BBBE518D397DF462C3B38AF758910AA` |
| `windows/driver/kvp_session_state_lab.c` | `6A3529C7164A5A5F1DC26F0950C61F75A1FAAD9B29E978E56F84331BC5037C0B` |
| `windows/driver/tests/trial_admission_invariants_test.c` | `F1FE4A9FCEBFE9EF5111A31FB6B0A1A48AEFD43F3A58D65DB52174615F841418` |
| `windows/driver/tests/trial_admission_invariants_test.py` | `5DA88C7F4B19CE688AEF5A0B68B2BAAAC07302921B9E7C937B49AA1B57F42439` |
| `windows/driver/tests/trial_admission_stubs/ndis.h` | `D79620F461A075E77AFFD74B4AD1BEF6647AB78E6A02E847F698D700916EAE67` |

## Limites et condition de reprise

Non exécutés : compilation WDK de ces sources, sécurité du token/SID réelle,
IRQL noyau, PnP, Driver Verifier, Pause/Halt Windows, admission KVL1, lien
Connected, trafic miniport, ARP/ICMP A/B. Aucune signature, installation ou
charge autorisée ou tentée. Les builds historiques ne qualifient pas ce patch.

Restent nécessaires avant ouverture : attestation de confiance KVP3/pompes et
identité conservée pour la même session ; transaction avec epoch/nonce/bail et
propriétaire communs pour tous les producteurs ; renouvellement/expiration
atomiques jusqu'aux effets ; preuve du contrat Pause/complétion et des durées
de vie Windows. Les corrections livrées améliorent la fermeture et son
drainage, sans prétendre avoir satisfait ces conditions. L'absence de preuve
maintient le refus, sans nouvel ACK pour le client.

## Reprise du 3 novembre depuis 3fd7b36 — fermeture terminale au matching

Nouvelle demande : examiner KVL1 → ACK noyau versionné → TX/RX/lien, sans
admission sur une simple assertion, et livrer tôt une correction exploitable
si les garanties ne permettent pas une ouverture sûre. Même branche et même
worktree, propres à `3fd7b367f6b6268cc3b520cf484772fcd248123c` au départ.

### Décision et plus petit invariant absent

**Aucun ACK de succès ni admission n'est ajouté.** Le verrouillage existant
permet d'observer et de fermer un état cohérent ; il ne fournit pas l'objet de
readiness authentifiée auquel tous les producteurs et le propriétaire devraient
se référer. KVL1 contient un ID KVP3 et des bits QUIC/TX/RX déclaratifs, sans
preuve conservée de leur validité. Le SID et les réservations prouvent l'accès
et la durée de vie locale, pas ces préconditions distantes.

Le plus petit invariant nécessaire au commit d'admission est : **tout effet
TX/RX ou indication Connected doit posséder une réservation du même propriétaire
d'admission authentifiée, liée à l'instance, à l'epoch, à la session et au bail ;
l'invalidation ferme atomiquement les nouvelles réservations et le drainage
attend le retour des réservations existantes avant libération.** Ce propriétaire
commun manque encore. `KvpDriverTrialRxEffectBegin` ne vérifie notamment que
le propriétaire de lien, séparément du bail et du registre ; verrouiller le
registre ne suffit donc pas à prouver l'exclusion d'un effet futur.

La course PauseComplete/retour physique PENDING reste un second prérequis de
durée de vie : ni la page Microsoft de NdisMPauseComplete relue à cette reprise,
ni les verrous applicatifs n'apportent de barrière de retour. Aucune nouvelle
simulation de cette course n'a été ajoutée. La voie synchrone n'est pas
substituée arbitrairement, car les dépendances de réentrée ne sont pas exclues.
Le refus est conservé sans en déduire que Windows interdit ou accepte cette
course. Références Microsoft : liens MiniportPause et NdisMPauseComplete de la
section précédente, relus à cette reprise.

### Correctif de source livré

Défaut reproduit sur `3fd7b36` : après une réservation obtenue avant l'échéance,
`KvpDataCandidateMatchReadinessTrial` pouvait constater l'expiration et sceller
le bail, tout en laissant `phase=ACTIVE`, `candidate_session` publié et le
propriétaire injecté actif. Le nouveau scénario `expiry-match`, exécuté avant
correctif, échoue sur l'assertion de révocation globale, retour subprocess `-6`.
Il ne provoque aucun Connected ni activation d'Admit.

Le helper de bail distingue maintenant un rejet non terminal (mauvais nonce
sur un bail vivant) d'un état terminal (expiration, régression d'horloge,
dérive d'identité ou bail déjà scellé). Dans le second cas, l'observation de la
session exacte met sa phase à REVOKED, pose la barrière, invalide son propriétaire
et retire sa publication avant de libérer les verrous extérieurs.

Le chemin garde les réservations déjà détenues, sans nouvelle acquisition de
rundown, verrouillage récursif, attente ou indication NDIS. Le helper de
dépublication sous verrou est partagé avec Unpublish et Stop, pour conserver
la comparaison de l'identité exacte et la barrière de la livraison précédente.

KVE1 et le matching KVL1 partagent désormais une même observation interne
liaison → registre → session → bail. KVE1 renvoie l'epoch et la deadline issus
de cette observation ; la duplication de ses contrôles séparés est supprimée.
Ce partage prépare la transaction, sans revendiquer un bug de linéarisabilité
supplémentaire sur l'ancien KVE1 et sans transformer son succès en permission.
Un effet RX déjà admis continue à retenir sa référence jusqu'au retour ; cette
fermeture n'est pas une annulation rétroactive ni un ACK de drainage.

### Contrat stable pour B et coordination

Le contrat binaire complet, offsets et endianness, figure dans
`windows/driver/DATA-TRIAL-READINESS-LAB.md`, section « Reprise depuis 3fd7b36 » :

- KVE1 : entrée exacte 24, KVE0 32 octets rendus dans une capacité au moins 32.
  Epoch/génération/deadline u64 little-endian aux offsets 8/16/24 ; nonce brut
  de 16 octets à 8 dans l'entrée.
- KVL1 : entrée exacte 72, sortie exigée zéro ; layout existant inchangé.
  Aucun ACK de readiness ; syntaxe valide refusée ACCESS_DENIED, Information=0.
- Aucun changement d'IOCTL, de version ou de parseur client requis ; les
  résultats KVE0 sont des instantanés périssables, jamais une admission.
- Admit, TX natif DATA_TRIAL et IOCTL de données restent fermés.

La tentative de message direct vers le chat orchestrateur
`01a19be7-c721-7953-9f97-7dcc46322b32` a été refusée par le connecteur : cible
« native ancestor », à joindre par le canal natif ou la réponse finale.
Aucun outil de message vers le parent n'est exposé dans cette session. Le
contrat a été annoncé en commentaire et est inclus dans cette remise ; ne pas
présenter la tentative comme un envoi réussi.

L'orchestrateur a annoncé l'INF distinct de `615efc7` et ses validations
InfVerif/Inf2Cat. Son commit exact vérifié en lecture seule est
`615efc76e238cacc9783ec46f7d6e8eaedd9b661`. Aucun fichier de
`windows/driver/package/**` n'est modifié ici. Le futur build doit porter sur
la source combinant cet INF et le patch noyau ; le gate MISSING annoncé reste
attendu jusque-là. Aucun gate WDK n'a été exécuté par A à cette reprise.

### Validation ciblée, sans répétition de la qualification complète

Deux scénarios ajoutés au banc existant, sans nouveau banc équivalent :

1. `expiry-match` : réservation avant échéance, effet RX conservé, matching à
   échéance, bail/session/publication/propriétaire fermés avant retour ; pas de
   nouvelle admission RX, drainage encore faux tant que l'effet est détenu,
   libération et observation répétée idempotente ensuite. RED avant correction,
   GREEN après.
2. `query-renew` : mauvais nonce/epoch sans révocation du bail vivant, puis
   snapshot verrouillé concurrent d'un renouvellement ; observation précédente
   et nouvelle deadline cohérentes, propriétaire toujours inactif. L'ordre est
   imposé par conditions et verrous des doublures, sans délai arbitraire.

Commande : `python3 windows/driver/tests/trial_admission_invariants_test.py`.
Résultat global **0**, les sept scénarios (cinq antérieurs + deux nouveaux)
terminent chacun à zéro, compilation utilisateur GCC avec ASan/UBSan et pthread.
Aucun diagnostic de sanitizer sur le correctif final. Ces tests ne prouvent pas
l'ordonnancement ou l'IRQL Windows.

Les onze régressions ciblées supplémentaires suivantes ont toutes terminé à
zéro sous WSL Ubuntu-26.04 ; la suite complète des 21 points d'entrée de la
livraison précédente n'a pas été répétée :

```text
security_trial_data_closed_test.sh
trial_link_revoke_gap_test.sh
readiness_contract_trial_test.sh
security_candidate_data_test.sh
ownership_session_state_test.sh
ownership_session_drain_test.sh
adversarial_session_kernel_test.sh
adversarial_lease_test.sh
link_owner_wiring_test.py
link_guard_wiring_test.py
trial_build_flags_guard_test.sh
```

Empreintes SHA-256 de la nouvelle source et du banc :

| Fichier | SHA-256 |
| --- | --- |
| `windows/driver/kvp_session_state_lab.c` | `C54E1E54A1C418D52B4A584C4AA8F11293A81AA6BEFD96D5409CEF20D8386CC4` |
| `windows/driver/kvp_session_lease_lab.c` | `BFA874E6891D30282AD82AAB0A58A0837E5F96441B3C59B88BFBA8774183191E` |
| `windows/driver/kvp_control_device_lab.c` | `8BBA3CDAAA62A67F3BBBD4E4478B36D887255BEB3A1BB787123219CA618DAFA3` |
| `windows/driver/tests/trial_admission_invariants_test.c` | `B08A59197E95E7754E8F9825C812E8CF689DAE109AB5142224B04E2C721AF41C` |
| `windows/driver/tests/trial_admission_invariants_test.py` | `C3591B78C4F77C0DE5597DA70D2136B748F24F19D3A60699AE0A3352C95084C8` |

Périmètre conservé : driver hors package et ce fichier de preuves uniquement.
Aucune modification client, `docs/ETAT_IMPLEMENTATION.md` ou main, aucun accès
VM, WDK, signature, installation, chargement ou relance QUIC. Le correctif est
une fermeture de source exploitable pour l'intégration ; l'admission effective
et son ACK restent **non développés**, le datapath Windows **non qualifié**,
sans gate provisoire.
