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

## Reprise ciblée après e612bc0 — barrière CLEANUP et ACK cible

Reprise locale le 3 novembre 2026 à 00:14 Paris, depuis le worktree propre
`p10-final-ndis-03` à `b74d7bc33bef76d30b7ea5d70924fa7dd8176adc`. Objectif demandé
avant 02:00 : plus petit contrat ACK KVL1 et propriétaire commun, ou diagnostic
précis avec refus conservé si l'ouverture n'est pas démontrée.

### Acquis intégrés pris en compte

La référence intégrée lue est `e612bc065cb28b453210113eb3d02d30ddd296f3`.
Le manifeste Git
`wdk-p10-final-ndis-8fab717-01/trial-manifest.json` enregistre la source
`8fab7177f9d5d9b2f3990ca14fbd1e9cb2b98830`, Debug et Release code 0,
Signing=Off, DriverInstalled=false. Aucun nouveau contrôle invité ni build par
A. Le diff pilote entre b74d7bc et e612bc0 contient uniquement l'INF distinct :
les sources noyau de b74d7bc ont donc bien été intégrées pour ce build. Le paquet
non signé est un acquis ; le pilote actif, le datapath et Pause Windows ne le
sont pas. Les historiques WDK 24a9b7e plus haut ne sont plus le dernier build.

### Frontière SID et contrat cible

Le service SID est explicitement accepté comme frontière de confiance : le
service vérifie QUIC, la politique et les deux pompes et en atteste l'état pour
le tuple exact. Le noyau ne doit pas prétendre vérifier QUIC lui-même. L'absence
de vérificateur QUIC dans le noyau n'est donc pas présentée comme le blocage.

`windows/driver/KVL1-ACK-RESERVATION-LAB.md` fixe la proposition compacte :
entrée KVL1 existante 72 ; ACK cible KVL0 v1 de **80 octets**, header 8 puis
LUID/génération/epoch à 8/16/24, nonce à 32, ID KVP3 à 48, deadline à 64 et
numéro d'admission non nul à 72 ; entiers u64 LE, identifiants opaques bruts.
Il décrit l'ownership, la confiance, la transaction, l'idempotence et la retraite.

**Cette proposition n'est pas implémentée ni annoncée comme capacité.** Le
profil actif KVL1 exige toujours sortie zéro et refuse l'admission. Une sortie
80 est actuellement invalide. Aucun ACK prepared/succès, activation ou nouveau
champ de capacité n'a été ajouté ; KVE1/KVE0 reste 24→32. Le client ne doit pas
utiliser ce layout avant implémentation et annonce explicites du profil.

### Invariants qui empêchent encore une ouverture sûre

1. Le propriétaire du lien ne conserve pas le tuple complet attesté. Son API
   Admit reçoit seulement une deadline ; les réservations RX utilisent un
   compteur sans identité d'admission. Chaque TX, TX_PULL, RX_PUSH et indication
   doit réserver le même propriétaire lié au FILE_OBJECT, à la session, à
   l'epoch, au nonce et au bail, avant un ACK de commit.
2. KVR1 et la deadline du propriétaire ne sont pas une transaction commune.
   Le timer tient owner.lock ; lui faire ensuite prendre le registre inverserait
   l'ordre registre → propriétaire de la révocation. Il faut relâcher ce verrou,
   protéger la durée de vie et revalider tuple/numéro/deadline sous l'ordre commun.
3. Le contrat de durée de vie autour de PauseComplete concurrent au retour
   physique PENDING reste non démontré. Les pages Microsoft MiniportPause et
   NdisMPauseComplete ont été relues ; aucune nouvelle simulation de cet ordre
   n'est ajoutée. Un délai/work item ne constitue pas une barrière de retour ;
   une attente synchrone ne supprime pas les dépendances de réentrée.

Le build WDK acquis ne lève pas ces trois conditions. Les références nécessaires
au futur propriétaire, leur libération avant/après les callbacks NDIS et les
conditions de non-réutilisation sont détaillées dans le contrat cible. Aucune
ouverture sûre n'est revendiquée sur le seul ajout d'un encodeur ACK.

### Défaut de fermeture reproduit et correction substantielle

Avant correction, `KvpFileBindingStopCandidate` posait closed=1 puis attendait
les opérations du fichier. La révocation de session appelée par CLEANUP venait
ensuite. Les workers RX indépendants ne retiennent pas ce rundown de fichier :
ils pouvaient encore trouver une publication ACTIVE et un propriétaire actif
pendant cette attente si le gate avait été ouvert. Le même ordre existait dans
Stop direct. Il ne faut pas utiliser le début de CLEANUP comme preuve que le
propriétaire est déjà invalidé.

Le nouveau cas `cleanup-before-wait` maintient une opération de fichier et un
effet de lien, démarre le vrai StopCandidate puis attend la fermeture du rundown.
Sur b74d7bc, assertion de révocation globale en échec, retour subprocess `-6`.
Le propriétaire actif est une injection de durée de vie, sans connexion QUIC
ni indication Connected : ce n'est pas une preuve d'authentification.

Correction : `KvpDataCandidateCloseBindingTrialLocked` ferme la session exacte,
son bail, sa publication et son propriétaire sous liaison → registre → session →
bail/propriétaire, avant toute attente de fichier. Elle compare LUID, génération,
claimant, numéro de revendication et session. Le verrou du registre protège
l'association candidate_owner, retirée par Forget avant destruction ; la durée
de vie du fichier est conservée par le dispatch appelant. Aucun nouveau rundown,
allocation, attente ou indication NDIS n'est effectué sous ces spinlocks.

Les deux Stop DATA_TRIAL utilisent cette barrière, couvrant CLEANUP et CLOSE
sans CLEANUP. La revendication n'est pas libérée prématurément ; la purge et
la retraite habituelles restent nécessaires. Le test passe après correction,
vérifie le refus d'un nouveau BeginControl/RxBegin, puis montre que le lien
reste non drainé jusqu'à la libération de l'effet déjà détenu, même après la fin
de l'attente de fichier. Un seul nouveau scénario a été ajouté au banc existant.

### Tests et limites

Les huit scénarios de `trial_admission_invariants_test.py` passent, code global
0. Dix autres points d'entrée ciblés passent également :

```text
security_trial_data_closed_test.sh
trial_link_revoke_gap_test.sh
security_candidate_data_test.sh
ownership_session_drain_test.sh
ownership_session_state_test.sh
ownership_rx_worker_test.sh
security_worker_late_admission_test.sh
link_owner_trial_test.sh
link_owner_wiring_test.py
link_guard_wiring_test.py
```

Le test KVL1/CLEANUP existant suspend son horloge fictive sous lease.lock. Sa
première exécution attendait binding.lock pour observer closed, alors que la
nouvelle barrière détenait binding.lock et attendait cette horloge : le banc
créait lui-même un cycle de libération de son horloge. Son observation a été
déplacée sur candidate_data_ready sous control.file_lock, avant la barrière.
Après cette correction du banc, il termine à zéro et contrôle toujours le
rundown KVL1/CLEANUP. Cette attente artificielle n'est pas attribuée au vrai
KeQueryInterruptTimePrecise, qui n'attend pas une condition du test.

Compilation utilisateur GCC sous WSL Ubuntu-26.04, pthread, ASan/UBSan : aucun
diagnostic sur le candidat final. Source WDK modifiée depuis 8fab717, donc
**aucun build WDK de ce nouveau patch**. Le contrat ACK reste proposé ; le
propriétaire commun, le renouvellement et le drainage Windows restent ouverts.

Empreintes SHA-256 de la correction et du banc :

| Fichier | SHA-256 |
| --- | --- |
| `windows/driver/kvp_file_binding_lab.c` | `6D18915E0452AE8C26727C7912F67AC2675FB3DAA25B194231564DC00902DCB4` |
| `windows/driver/kvp_session_state_lab.c` | `1154E7970C71EA127D60D039BA8B6C6E446F504AAC81118B3D585949D45BCDDA` |
| `windows/driver/tests/trial_admission_invariants_test.c` | `02F8A9092442C6AEE4BB472A29FCB73106FD2DFE9D97C28C109B2AC9A51F177E` |

La branche intégrée, main, les packages, le client et les docs généraux restent
intacts. Aucun accès VM, build, signature, installation, chargement, changement
production ni relance QUIC. Les gates Admit/data sont conservés fermés.

## Jalon suivant — tuple du propriétaire et références TX/RX numérotées

Reprise du 3 novembre à 00:35 Paris sur `p10-final-ndis-03`, propre au départ à
`6468f83ae7d535ba973af62b0a267bc8ce97aab2`. Intégration du jalon précédent
vérifiée en lecture seule : `e2a8b1ca2bf6e6990bbb115c09fa864d57d8bcba`.
L'orchestrateur annonce WDK Debug/Release et paquet exact code 0 pour cette
source. Aucun nouveau build ou contrôle invité par cet agent.

### Source implémentée, sans admission ni ACK

Le propriétaire existant du miniport contient désormais un
`KVP_LINK_TUPLE_TRIAL_LAB` : identités opaques du binding de fichier et de la
session, claimant, numéro de revendication, LUID, génération PnP, epoch, nonce
de bail, ID KVP3, deadline et flags explicitement attestés par le service.
Un plancher d'horloge noyau accompagne la préparation sans faire partie de
l'identité du tuple. Les comparaisons sont champ par champ, sans dépendance au
padding de struct C. Les adresses opaques ne sont pas déréférencées par le
propriétaire après fermeture du fichier/session.

`KvpDataCandidatePrepareReadinessTrial` prépare ce tuple dans la transaction
réelle de binding/registre/session. Les identités de stockage et de revendication
sont dérivées du noyau ; le service fournit ID KVP3, nonce, epoch et flags.
La frontière de confiance reste le SID, à vérifier par le futur appelant IOCTL.
Aucune fonction de vérification QUIC noyau n'est inventée. Les flags partiels
sont refusés. La deadline est recontrôlée sous lease.lock, tenu jusqu'à la
préparation : un renouvellement déjà entré ne peut pas substituer une autre
deadline pendant ce commit de préparation.

Le pont réel `KvpDriverTrialPrepareLinkOwner`, ajouté dans `ndis_skeleton.c`,
vérifie l'instance, les ressources et le tuple dérivé avant de prendre send_lock
puis owner.lock. Il refuse un adaptateur stopping/removed. Ses corps et celui
du pont de révocation sont extraits sans modification par le nouveau banc.

`KvpLinkOwnerTrialPrepare` réserve un numéro monotone sans jamais mettre
active à 1. La répétition du tuple exact rend le même numéro et ne consomme
pas le compteur. Un autre ID/deadline sur le même claimant ne remplace pas
la préparation. Après fermeture, l'ancien tuple ne peut pas être ressuscité,
y compris après Resume. Un remplacement exige drainage complet, état de lien
déconnecté, même instance PnP, epoch non régressif et numéro de revendication
noyau strictement supérieur. Le registre et sa barrière restent l'autorité
qui permet ou refuse cette nouvelle revendication. Les compteurs ne bouclent
pas : zéro après épuisement ferme les nouvelles préparations/réservations.

**Le dispatch KVL1 n'appelle pas cette nouvelle API de préparation.** Il reste
lecture/validation puis ACCESS_DENIED, Information=0. Aucun tuple n'est donc
créé et aucun compteur n'est consommé par une requête KVL1 utilisateur refusée,
rejouée ou non. La préparation est un point d'entrée noyau interne pour le
prochain raccordement, pas un ACK prepared et pas une admission. L'ACK cible
de 80 octets reste non implémenté/non émis ; KVE1/KVE0 est inchangé.

### Réservations d'effets et fermetures

`KvpLinkOwnerTrialReserveEffect` et `ReleaseEffect` ajoutent des références
TX/RX typées, bornées à 32 slots, liées au tuple complet, au numéro
d'admission réservé et à un numéro d'effet jamais réutilisé. Chaque slot garde
l'adresse privée du jeton. Une copie, un ancien numéro, une identité différente,
une référence encore occupée ou une double libération sont refusés sans
modifier les autres compteurs. La libération est sérialisée sous owner.lock,
ne déréférence aucun FILE_OBJECT/session et peut terminer après révocation.
L'appelant doit conserver sa vraie référence PnP et son stockage jusqu'au retour.

La primitive exige la validation courante du bail et de l'état RUNNING sous
les protections extérieures jusqu'à Reserve. Elle ne transforme pas un ancien
snapshot en permission. **Les callbacks data réels ne sont pas encore raccordés
à ces nouvelles références.** L'ancien compteur RX refuse un propriétaire lié
à un tuple, ce qui interdit ce contournement lors du futur raccordement.

Les fermetures existantes par révocation, Stop, Pause et retrait scellent
maintenant le tuple sans effacer les références en cours. Les compteurs TX et
RX typés participent à RevocationDrained, à l'attente d'indication Disconnected
et au drainage de Pause. KVX1/CLEANUP atteignent ce scellement par le pont de
révocation déjà raccordé ; Pause/Halt/retrait/shutdown le font également par
leurs chemins existants. Resume ne retire pas le scellement.

Le timer ferme aussi une préparation expirée alors que active=0. Il ne prend
aucun verrou du registre depuis owner.lock. La deadline d'un tuple lié ne peut
pas être étendue par le renouvellement historique du propriétaire : celui-ci
refuse désormais les tuples liés, en attendant la transaction KVR1 commune.

### Audit d'ordre des verrous

Revue statique des acquisitions imbriquées pertinentes, sans prétendre à une
qualification IRQL/ordonnancement Windows :

| Chemin relu | Ordre et absence d'inversion relevés |
| --- | --- |
| Préparation nouvelle | binding → registry → session → lease → send_lock → owner. Aucun callback NDIS, allocation ou attente dans cette chaîne. |
| Publish et TransferActiveClaim | binding → registry → session, compatible avec le préfixe ci-dessus. |
| Activate / Renew / Reserve de session | Les phases session sont lues/modifiées sous session.lock puis ce verrou est rendu avant les acquisitions de binding/registry/lease. Aucun session-held → binding/registry ajouté. |
| Send et Work/RxAcquire miniport | Le send_lock initial est rendu avant les acquisitions de session/registry ; le resolver prend registry avant send_lock. WorkFinish/RxFinish ne reprennent pas le registre sous send_lock. |
| Pause / Restart / Halt / retrait | Les étapes send_lock, propriétaire et registre sont séparées ; aucun send_lock n'est conservé lors d'une reprise du registre. Le pont de révocation prend registry → owner et ne reprend pas send_lock. |
| Timer / callbacks de drainage | owner.lock est rendu avant l'indication NDIS et avant le callback de drainage qui termine le travail sous send_lock. Aucun owner-held → registry/session/lease/send_lock. |
| Réservations / libérations d'effets | La primitive prend seulement owner.lock ; les protections extérieures sont une précondition de Reserve. Release ne reprend aucune protection extérieure. |
| Retraite RX | Le verrou du propriétaire de retraite, distinct du propriétaire de lien, peut précéder registry → session → lease. La préparation nouvelle compare son adresse opaque et ne prend jamais ce verrou de retraite en sens inverse. |

Le futur renouvellement/expiration coordonné ne devra pas introduire
owner → registry : cela fermerait un cycle avec la préparation/révocation.
Cette intégration reste à concevoir sous l'ordre commun ou par revalidation
en deux étapes ; elle n'est pas remplacée par un snapshot.

### Deux cas adverses nouveaux seulement

Commande : `python3 windows/driver/tests/link_owner_tuple_test.py`.
Compilation des sources réelles session/bail/registre/retirement/propriétaire
avec deux ponts miniport extraits, GCC utilisateur, pthread et ASan/UBSan.

1. `transaction` : préparation du tuple complet via la vraie revendication
   transférée ; refus d'effets TX/RX sur un tuple seulement préparé ; 128 rejeux
   idempotents sans consommation du compteur ; refus d'ID/epoch/flags partiels ;
   expiration de la préparation inactive sans Connected ; scellement conservé
   après fermeture fichier, Stop/Resume et retrait.
2. `effects` : l'état futur actif est **injecté uniquement dans le test** pour
   éprouver la durée de vie, jamais obtenu par KVL1/Admit. Références TX et RX
   sous les protections extérieures, refus de mauvaise revendication/numéro et
   de l'ancien compteur RX, copie de jeton rejetée, deux threads libérant le
   même jeton avec une unique réussite, révocation pendant RX, refus de nouvelles
   réservations/réadmission, Pause non drainée jusqu'au dernier RX puis callback
   unique. La doublure d'indication refuse tout Connected.

Les deux cas terminent à zéro. Aucun succès réseau ou preuve QUIC/SID n'est
déduit de cette injection ; aucun chemin du code propriétaire livré ne met
active à 1. Le test vérifie aussi statiquement l'absence d'appel à la nouvelle
préparation dans le dispatch KVL1 fermé.

Douze régressions ciblées supplémentaires terminent à zéro :

```text
security_trial_data_closed_test.sh
trial_link_revoke_gap_test.sh
trial_admission_invariants_test.py     (huit scénarios antérieurs)
link_owner_trial_test.sh
readiness_contract_trial_test.sh
security_candidate_data_test.sh
ownership_session_state_test.sh
ownership_session_drain_test.sh
security_worker_late_admission_test.sh
link_owner_wiring_test.py
link_guard_wiring_test.py
trial_pause_link_test.py
```

Aucun diagnostic ASan/UBSan sur les sources finales. Les trois doublures de
pont existantes ont reçu un stub de préparation qui refuse, afin de conserver
la portée de leurs essais de fermeture. Aucun nouveau test de la course de
retour physique PENDING n'a été ajouté.

### Invariants restant avant ACK/data

L'activation du propriétaire, l'ACK et son annonce de capacité, le raccordement
de tous les producteurs aux références typées, le renouvellement KVR1 atomique
avec le bail et le propriétaire, et l'expiration coordonnée de la publication
restent à réaliser. Les références typées ne remplacent pas les pins/rundowns
Windows ni leur qualification. La réserve Microsoft sur PauseComplete avant
retour physique PENDING est conservée intégralement ; un worker ou un délai
ne la résout pas. KVL1/Admit et les données restent fermés, sans succès factice.

SHA-256 des sources finales principales et du nouveau banc :

| Fichier | SHA-256 |
| --- | --- |
| `windows/driver/ndis_link_owner_trial_lab.c` | `018B4530DC5CA68749E8AAC870C100EC8DCA90E2454F6EB97FCBF6AF831439F8` |
| `windows/driver/ndis_link_owner_trial_lab.h` | `139C24567DCC24BF4B37705B92CA0C3A6CC2F4DC9C713A47E3C5784EF9BC2AEA` |
| `windows/driver/kvp_session_state_lab.c` | `8998C43A497B633236B6AC8F0895494080A3CCB7C45CAAC910A1C29041C0D304` |
| `windows/driver/ndis_skeleton.c` | `60A99A3F477FD9DFFA60CE9F1AE5B3130AC81F7D8917969525D3AE1508204168` |
| `windows/driver/tests/link_owner_tuple_test.c` | `08D6403344E410785C1AC993057E4547F35018CE090AEF5A779D50C41DABE594` |

Modifications strictement sources/tests NDIS et cette preuve. Aucun fichier de
documentation générale ou du driver, client, package ou branche intégrée n'est
modifié. Aucun WDK, signature, installation, chargement, accès VM ou production.

## Jalon KVR1 et expiration sans trafic — 3 novembre 2026, avant 01:30 Paris

Parent exact de ce jalon : `c74a74151c8c99cd1efbdf719678ed863136aa7d`,
intégré par l'orchestrateur comme `c494dac3cb6f1686fb5eff04456d3f213a3fc3ad`.
Travail exclusivement dans le worktree `p10-final-ndis-03`. Cette section
remplace les limites du jalon précédent seulement pour les corrections décrites
ci-dessous. Le renouvellement conjoint réussi, l'ACK et les données restent
non qualifiés et fermés.

### Défaut confirmé et décision de livraison

`KvpSessionStateRenew` appelait `KvpSessionLeaseRenew` après avoir relâché
`state.lock`. Le renouvellement ne connaissait pas la préparation du propriétaire.
La préparation pouvait donc survenir après sa recherche du binding, puis le
bail seul pouvait changer d'échéance. Vérifier la phase après l'appel, ou lire
KVE0 ensuite, ne rend pas atomiques ces deux écritures.

Le correctif livré choisit le refus avec fermeture explicite autorisé par la
revue, sans refonte du contrat de renouvellement ni nouvel ACK provisoire :

- `trial_renewing`, sous `state.lock`, exclut la préparation pendant toute
  l'opération KVR1 du bail de contrôle, y compris recherche du binding et
  vérification finale. Un second renouvellement est refusé sans effacer la
  barrière du premier.
- Une préparation réussie enregistre son numéro dans la même transaction
  `binding → registry → session → lease → send_lock → owner` que sa création.
  Ce marqueur terminal de session n'est jamais effacé pour la réadmettre.
- Si ce numéro existe, KVR1 met d'abord la phase à REVOKED sous `state.lock`,
  puis dépublie, ferme le propriétaire et scelle le bail avant de répondre
  NOT_ACCEPTED avec échéance zéro. **Aucun appel à LeaseRenew dans ce cas.**
  Toute tentative KVR1 atteignant ce chemin, y compris un rejeu, est terminale
  pour cette préparation. Le numéro et l'ancienne échéance du tuple restent
  conservés pour son identité et son drainage ; le tuple est scellé/inactif.
- Sur un bail sans préparation, le renouvellement de contrôle existant reste
  disponible. Mauvais nonce ou ancienne échéance sont refusés sans consommer
  de numéro ni révoquer un bail encore valide. Une fermeture concurrente peut
  faire échouer le résultat ; aucune préparation n'a pu se glisser pendant
  cette opération.
- La révocation après un échec terminal de renouvellement utilise désormais
  la référence rundown déjà détenue (`RevokeReserved`). Elle ne tente plus
  d'en reprendre une quand un drain concurrent peut en avoir fermé l'accès.

Ce résultat ne constitue pas le KVR1 conjoint attendu pour un futur ACK. Le
plus petit invariant restant est un point de commit unique, sous les protections
du tuple courant et du cycle miniport, qui valide nonce/ancienne échéance/horloge,
préserve le numéro d'admission et écrit **la même nouvelle échéance** dans le
bail, `owner.deadline` et `owner.tuple.deadline`, ou ne modifie aucun des trois
et ferme la session. Appeler l'ancienne fonction LeaseRenew en tenant ces
locks reprendrait binding/registry dans le mauvais ordre. Il faudrait extraire
sa primitive sans recherche du binding, puis raccorder et éprouver ce commit
avec le propriétaire et les réservations d'effets. Cette refonte n'est pas
introduite partiellement sous la limite de livraison.

### Expiration et scellement de publication à trafic nul

Le timer périodique existant appelle maintenant un observateur effectivement
raccordé dans `KvpInitialize`, avant publication de l'instance. Après lecture
du callback sous `owner.lock`, il **relâche ce lock avant l'appel**.
`KvpDriverTrialLeasePoll` transmet le registre global déjà initialisé et
l'adresse de l'entrée de son adaptateur à `KvpDataCandidatePollLeaseTrial`.

Sous `registry.lock`, le contrôle retrouve exactement cette entrée encore
publiée et exige `candidate_session == candidate_owner`. Sous `session.lock`,
il réutilise le contrôle de bail courant qui prend `lease.lock` et scelle sur
expiration, recul d'horloge ou dérive d'identité PnP. Un résultat terminal ferme
la phase, le bail, la publication, la barrière de réadmission et le propriétaire
avant de rendre les protections extérieures. Aucune admission, indication NDIS,
attente ou recherche de binding n'a lieu dans cet observateur. Il consulte
l'échéance courante sous lock ; un ancien timeout nominal ne révoque donc pas
un bail de contrôle renouvelé avant sa nouvelle échéance.

Il s'agit d'un entretien périodique, sans garantie de latence Windows de 10 ms.
La période nominale ne prouve aucune sûreté de Pause et n'autorise aucun effet
à partir d'un instantané. Les gates d'admission/données restent fermés.
Le recul d'horloge détecté par cet entretien est celui du plancher du bail ;
il ne constitue pas une horloge de commit commune avec les lectures ultérieures
du propriétaire. La transaction globale future doit également coordonner ces
planchers, sans déduire d'un contrôle périodique un droit d'effet plus tardif.

### Ordre des locks et durée de vie revus

- Préparation et CLEANUP : `binding → registry → session → lease`, puis
  `send_lock → owner` pour préparer, ou `owner` pour révoquer après avoir
  relâché lease. Aucun lock extérieur repris depuis owner.
- Renouvellement : barrière sous session, **relâchée** avant le chemin existant
  binding/registry puis lease ; vérification finale sous session une fois
  ces locks relâchés. La révocation conservant le rundown prend session,
  le relâche, prend registry/owner, les relâche, puis prend lease.
- Timer : owner pris seulement pour copier le callback, relâché ; puis
  `registry → session → lease` et éventuellement owner, lease étant déjà
  relâché. Retour de l'observateur avant les indications du timer.
- `Forget` retire les associations sous registry avant la destruction des
  locks session/bail. `Withdraw` retire l'entrée sous le même lock. Le timer
  ne prend aucun nouveau rundown et ne conserve aucune adresse de session
  après avoir relâché registry. Le contexte adaptateur et le registre restent
  vivants jusqu'à la fin du timer périodique et de Halt/Unload respectivement.
- Pause/Halt ne conservent ni send_lock ni owner en entrant dans StopByInstance.
  Halt retire l'instance puis détruit le timer avant ressources/adaptateur.
  L'échec Initialize détruit également le timer avant de libérer son contexte.

Pour le timer périodique, [NdisCancelTimerObject](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nf-ndis-ndiscanceltimerobject)
exige PASSIVE_LEVEL et décrit le flush des DPC en cours. Ce mécanisme existant
borne la durée de vie du nouveau callback ; il ne démontre pas l'ordre de
PauseComplete par rapport au retour physique de MiniportPause.

### Tests ciblés exécutés sur la source finale

Commande : `python3 windows/driver/tests/link_owner_tuple_test.py` sous
WSL Ubuntu-26.04, GCC utilisateur, pthread, `-Wall -Wextra -Werror`, ASan/UBSan.
Le banc compile les vrais modules et extrait trois ponts du miniport, dont le
nouvel observateur. Les anciennes hypothèses tuple/références restent couvertes.
Deux nouvelles hypothèses sont éprouvées par quatre scénarios supplémentaires :

1. Exclusion KVR1/préparation : `renewal-barrier` suspend sans délai arbitraire
   le vrai renouvellement après sa recherche du binding, à la lecture d'horloge
   sous lease.lock. Une préparation et un second renouvellement doivent revenir
   refusés sans attendre ce lock ni perdre la barrière. Après reprise, le bail
   de contrôle se renouvelle, le rejeu de son ancienne échéance échoue sans
   révocation, le timer à l'ancienne échéance garde la publication valide,
   puis une préparation lie le nouveau deadline et le numéro 1. Le KVR1 frais
   suivant est refusé et scelle bail/publication/propriétaire sans prolongation
   seule ni consommation de numéro. Stop/Resume et retrait ne réadmettent rien.
   Variante `renewal-revoke` : KVX1/révocation pendant ce même renouvellement
   suspendu ; aucune réussite résiduelle, bail scellé et publication retirée.
2. Entretien sans trafic : `idle-expiry` et `idle-rollback` n'appellent que
   le timer après préparation, à l'échéance ou avec recul d'horloge. Ils exigent
   bail scellé, phase révoquée, publication retirée, barrière exacte, propriétaire
   inactif/scellé, numéro inchangé ; horloge redevenue valide, rejeu et KVR1 ne
   ressuscitent rien. La doublure refuse toute indication Connected.

Le banc appelle également le timer avant publication, après Forget/destruction
des locks de session et après retrait de l'entrée, avant annulation du timer.
Ces appels ne touchent pas de session disparue. Le test de raccordement source
vérifie que l'observateur est inscrit dans Initialize avant publication.
Six scénarios du banc terminent à zéro, sans diagnostic ASan/UBSan.

Douze régressions ciblées terminent également à zéro :
`trial_admission_invariants_test.py` (huit cas),
`security_trial_data_closed_test.sh`, `trial_link_revoke_gap_test.sh`,
`link_owner_trial_test.sh`, `readiness_contract_trial_test.sh`,
`link_owner_wiring_test.py`, `link_guard_wiring_test.py`,
`trial_pause_link_test.py`, `security_candidate_data_test.sh`,
`ownership_session_state_test.sh`, `ownership_session_drain_test.sh`,
`security_worker_late_admission_test.sh`. Les doubles NDIS/pthread ne sont pas
une preuve d'ordonnancement, d'IRQL ni d'intégration Windows réelle.

### Contrat livré et gates restants

Pas de changement binaire : KVE1 24 → KVE0 32 ; KVL1 72 octets, toujours
refusé, sortie zéro ; aucun ACK actif. Le projet KVL0 versionné de 80 octets
reste seulement le contrat documentaire du jalon antérieur. Aucune assertion
de QUIC ou de pompes n'est fabriquée par le noyau ; le SID du service demeure
la frontière explicite de l'attestation future.

Les exigences [MiniportPause](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nc-ndis-miniport_pause)
et [NdisMPauseComplete](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nf-ndis-ndismpausecomplete)
ont été relues ce tour. SendComplete des sends et retour des RX restent requis.
Ces pages ne démontrent pas une complétion concurrente avant le retour physique
PENDING ; cette réserve demeure entière. Aucun worker, délai ou succès du banc
ne lève ce point. L'ACK/admission, le renouvellement conjoint réussi et le
raccordement effectif de tous les producteurs aux références numérotées restent
à démontrer. KVL1/Admit, TX_PULL/RX_PUSH et TX natif DATA_TRIAL restent fermés.

Aucun build WDK de ce jalon : gate `MISSING_FOR_CURRENT_SOURCES` jusqu'au build
par l'orchestrateur du commit exact intégré, avec l'INF DATA_TRIAL ajouté dans
sa branche. Aucun fichier package/INF, client ou documentation générale modifié.
Aucune signature, installation, charge de pilote, VM, campagne QUIC ou mutation
de production effectuée.

## Jalon commit positif KVR1 préparé — 3 novembre 2026, avant 02:00 Paris

Parent exact : `da92c890e5d525f5fc09d45daa96cf8450b312a5`, intégré comme
`79c9df3a90017e0f535e7f2e7f1b59f3b8d6e60c`. Worktree et branche distincts
`p10-final-ndis-03`. Ce jalon remplace le refus systématique de KVR1 **sur un
propriétaire préparé et inactif** par le commit conjoint décrit ci-dessous.
Il ne modifie ni KVL1/Admit/data ni le code Pause.

### Point de commit livré

La préparation conserve désormais également l'identifiant KVP3 attesté dans
la session, sous les mêmes locks que son numéro. Un KVR1 qui observe ce numéro
emprunte `KvpSessionStateRenewPrepared`, au lieu de l'ancien renouvellement
qui ne connaissait que le bail. La barrière précédente `trial_renewing` reste
en place pour empêcher une préparation pendant un renouvellement de contrôle
sans propriétaire préparé.

La nouvelle transaction possède déjà le rundown de session et prend une
réservation temporaire fichier/PnP **avant** ses locks. Elle acquiert ensuite :

```text
binding → registry → session → lease → send_lock → owner
```

Sous binding/registry/session, elle revalide le fichier ouvert, la publication
exacte, session/propriétaire, claim et sa génération, LUID/génération PnP,
epoch courant non pausé, absence de barrière de révocation et phase active.
Le matching de bail existant valide identité, nonce et horloge sous lease.lock.
Une ancienne échéance KVR1 est un rejeu : refus sans modifier les échéances.

Sous lease.lock, la transaction reconstruit le tuple complet depuis les
identités noyau, le nonce du bail et l'ID KVP3 conservé lors de la préparation.
Elle revalide active/sealed/deadline ; une inspection concurrente peut encore
avoir avancé le plancher du bail ou l'avoir scellé après le premier matching.
Le pont miniport dérive les adresses des vrais champs du bail depuis la
session publiée, prend send_lock, vérifie stopping/removed, puis appelle
`KvpLinkOwnerTrialRenewPrepared`. **Aucune reprise de binding/registry ni
aucun appel à LeaseRenew dans ce chemin préparé.**

Sous owner.lock, avec tous les locks extérieurs encore détenus, une nouvelle
lecture d'horloge valide les deux planchers et l'ancienne échéance. Le commit
exige le tuple complet et le même numéro, propriétaire préparé non scellé,
inactif, non arrêté/retiré, sans effets TX/RX ni état de lien indiqué en cours
de fermeture. Le TTL a été borné par le coordinateur ; addition sans overflow
et prolongation stricte sont revérifiées à cet instant.

Le point positif écrit, **avant le premier unlock de owner**, avec la même
valeur `now + ttl` :

```text
lease.session.deadline = owner.deadline = owner.tuple.deadline
lease.last_time = owner.last_time = owner.tuple.observed_time = now
```

Le numéro, les sélecteurs, nonce, KVP3 et flags attestés sont conservés.
`active` reste zéro ; aucune référence d'effet n'est créée. Les adresses de
commit sont des champs internes nonpaged et protégés du bail courant, jamais
des pointeurs fournis par IOCTL. Aucun callback ou acquisition d'un lock
extérieur n'intervient dans cette primitive.

### Échec et révocation

Mauvais nonce sur bail vivant, ancien deadline/rejeu ou TTL hors bornes sont
refusés sans prolongation ; les deux premiers restent non terminaux, le TTL
invalide rend INVALID_DATA. En revanche, expiration, recul d'horloge terminal,
tuple incohérent, propriétaire déjà scellé, cycle miniport non courant ou
impossibilité de commettre provoquent scellement et dépublication sous les
protections extérieures. Un échec au commit ne prolonge aucun deadline.
L'échéance retournée est zéro. Le bail scellé efface son snapshot ; le
propriétaire conserve ses anciens sélecteurs/échéances pour identité et
drainage, inactif et fermé. L'égalité des trois échéances est l'invariant
du **succès vivant**, pas celui d'un snapshot effacé après révocation.

La course avec KVX1 est linéarisable : si la révocation prend la phase/les
protections avant le commit, celui-ci échoue ; si le commit précède la
révocation, KVR1 peut réussir puis être immédiatement révoqué. Il ne promet
aucune permission d'effet après son retour. Les tentatives avec le deadline
courant après révocation restent refusées, sans renaissance du tuple.

### Ordonnancement et durée de vie

La sélection publique du chemin préparé prend seulement session.lock puis le
relâche avant toute recherche de binding. La réservation temporaire conserve
le fichier et l'instance pendant la transaction. Le chemin conjoint ne prend
aucun rundown supplémentaire sous ses locks et ne fait aucune attente NDIS.
Toutes les acquisitions nouvelles suivent l'ordre ci-dessus. Le matching
prend puis relâche lease sous les trois locks extérieurs ; le commit reprend
lease avant send_lock/owner et revérifie les champs pouvant avoir changé.

Le timer continue à relâcher owner avant registry/session/lease. Typed Release
ne prend que owner. Pause/Halt ferment owner puis le relâchent avant send_lock
et registry ; ils n'en détiennent aucun dans l'ordre inverse de la transaction.
CLEANUP garde binding → registry → session puis lease/owner pour fermer.
L'annulation du timer, les attentes de rundown et les indications NDIS sont
hors de cette transaction. Les protections existantes Forget/Withdraw avant
destruction de stockage restent utilisées, sans nouveau propriétaire mémoire.

### Tests adverses ciblés et régressions

`python3 windows/driver/tests/link_owner_tuple_test.py` compile les vrais modules
C et quatre ponts miniport extraits, avec GCC utilisateur, pthread, ASan/UBSan,
`-Wall -Wextra -Werror`. Douze scénarios terminent à zéro : les six précédents
(dont le cas renouvellement/préparation mis à jour pour vérifier le succès
conjoint inerte), puis six cas ciblés nouveaux :

- `commit-expiry` : suspendre à la lecture d'horloge finale, après matching,
  puis atteindre exactement l'ancienne échéance ; refus/scellement, aucun
  deadline propriétaire prolongé.
- `commit-rollback` : même fenêtre, horloge ramenée sous le plancher acquis
  lors du matching ; refus/scellement sans extension partielle.
- `commit-concurrent` : deux threads KVR1 sur la même ancienne échéance ; une
  seule réussite, l'autre sortie zéro, trois deadlines identiques, même numéro,
  rejeu ensuite refusé sans révoquer le tuple renouvelé.
- `commit-revoke` : commit suspendu sous tous les locks, révocation concurrente
  engagée puis reprise ; le commit précède la révocation, qui scelle exactement
  la publication et le bail. KVR1 avec le nouveau deadline est ensuite refusé.
- `commit-mismatch` : dérive de génération du claim dans le tuple propriétaire ;
  aucune prolongation, scellement de la session et de la publication.
- `commit-visible` : crochet de test **après le vrai unlock de owner** ; le
  thread de commit conserve encore binding/registry/session/lease/send_lock.
  Il capture les champs du bail qu'il protège. Un autre lecteur peut prendre
  owner et doit déjà observer exactement ce deadline/plancher dans le tuple
  et le propriétaire. Cela teste la fenêtre d'une prolongation du propriétaire
  rendue visible avant celle du bail, sans sommeil ni délai comme argument.

La doublure d'indication interdit Connected dans tous ces essais. Aucun état
actif n'est injecté dans les nouveaux cas KVR1. Le crochet d'unlock est limité
au stub et à la compilation du banc, absent des sources exécutées du pilote.

Douze régressions ciblées passent également :
`trial_admission_invariants_test.py` (huit cas),
`security_trial_data_closed_test.sh`, `trial_link_revoke_gap_test.sh`,
`link_owner_trial_test.sh`, `readiness_contract_trial_test.sh`,
`link_owner_wiring_test.py`, `link_guard_wiring_test.py`,
`trial_pause_link_test.py`, `security_candidate_data_test.sh`,
`ownership_session_state_test.sh`, `ownership_session_drain_test.sh`,
`security_worker_late_admission_test.sh`.
Les trois anciennes doublures de pont refusent explicitement la nouvelle
opération : aucun succès n'est inventé pour faire passer leurs essais.

### Limites et remise

Ce commit positif ne concerne que la préparation inerte. Le renouvellement
d'un futur propriétaire activé ou détenteur d'effets est volontairement refusé
et scellé ; son éventuel support exige le contrat d'effets/ACK et sa preuve.
Le succès présent ne crée ni admission ni attestation QUIC/pompes et n'autorise
pas l'emploi ultérieur d'un instantané comme droit d'effet. Le SID du service
reste la frontière explicite de l'attestation future.

KVE1 24 → KVE0 32, KVL1 72 refusé/sortie zéro, aucun ACK actif : formats
inchangés. Aucun changement à Pause ; sa réserve sur PauseComplete avant le
retour physique PENDING reste entière, sans preuve tirée d'un worker ou délai.
Admit, TX_PULL/RX_PUSH et TX natif DATA_TRIAL restent fermés. Les essais sont
locaux et simulés pour NDIS/horloge ; aucune qualification d'ordonnancement ou
d'IRQL Windows n'en est déduite.

WDK `MISSING_FOR_CURRENT_SOURCES` jusqu'au build exact après intégration par
l'orchestrateur avec son INF. Aucun build WDK, VM, signature, installation,
chargement, réseau réel ou campagne QUIC exécuté. Aucune modification client,
package/INF, branche intégrée, main ou documentation générale ; uniquement
sources/tests NDIS et cette preuve.

## Revue KVL1 72 → KVL0 80 — 3 novembre 2026, remise avant 06:00 Paris

Base du worktree A : `287d5f18994fcc212eb4217a80e978cf6342e63d` ; intégration
vérifiée : `dc0de1e69e95fc8dc6d0f27abf6ba6440fd468bf`. L'orchestrateur signale
le build EWDK exact réussi de cette intégration. Aucun nouveau WDK exécuté ici.

**Décision : aucun ACK positif, aucune ouverture de données ou Connected.**
Le contrat interdit expressément un ACK de préparation. L'admission sûre
implique d'abord le raccordement complet des effets et la qualification de
Pause. Cette reprise livre le diagnostic précis, l'actualisation du contrat
et deux tests de fermeture/ordonnancement, sans nouveau codec ni API inactive.

### Ce qui est acquis et ce qui manque réellement

| Élément | Source revue | Conclusion actuelle |
| --- | --- | --- |
| Sujet effectif à chaque IOCTL | `KvpControlDispatch`, `KvpServiceIrpAllowedLab` | Contrôle sur même FILE_OBJECT, au thread/processus demandeur et à PASSIVE ; capture/verrouillage du sujet puis SeAccessCheck UserMode sur le SID service. Un handle dupliqué n'hérite pas de l'autorisation. La doublure de dispatch ne constitue pas une preuve de token Windows. |
| Préparation complète | `KvpDataCandidatePrepareReadinessTrial` | Tuple fichier/session/claim/génération/LUID/epoch/nonce/KVP3/deadline/flags et numéro, inerte ; le dispatch KVL1 ne l'appelle pas. |
| KVR1 conjoint | `KvpSessionStateRenewPrepared`, `KvpLinkOwnerTrialRenewPrepared` | Acquis pour préparation **inactive**. Le commit refuse/scelle si active ou effets TX/RX présents ; l'utiliser inchangé après un ACK actif révoquerait le premier renouvellement valide. |
| Effets typés | `KvpLinkOwnerTrialReserveEffect/ReleaseEffect` | Primitives disponibles, appels uniquement dans le banc. Aucun TX natif, TX_PULL, RX_PUSH ou worker réel n'y est raccordé. |
| RX worker | `KvpRxWorkerCallbackLab` | Utilise encore `KvpDriverTrialRxEffectBegin` → ancien compteur RxBegin ; celui-ci refuse un owner lié à un tuple. Les tickets de staging/worker n'embarquent pas le numéro du propriétaire commun attesté. |
| TX natif | `KvpSend` | DATA_TRIAL force tx_ready=FALSE. Le chemin de copie et SendComplete n'a pas de référence typée d'admission. |
| Données IOCTL | `KvpControlDispatch` | Hard-deny TX_PULL/RX_PUSH avant preflight. Le retirer seul ne crée ni transaction propriétaire ni propagation de génération dans les queues. |
| KVL1 et capacité | `KvpControlReadinessTrial`, `KvpCapsLab` | KVL1 observe puis refuse, sortie exigée zéro ; 80 octets invalide. Aucun profil ACK annoncé ; Admit refuse toujours. |

Le contrôle du SID effectif est bien une frontière d'attestation du service,
pas un motif pour demander une preuve QUIC supplémentaire au noyau. Les flags
7 attestent QUIC et pompes TX/RX de la même session ; ils ne fournissent pas le
raccordement manquant aux effets du miniport. Aucun ACK 80 « prepared » n'est
une solution conforme au contrat demandé.

### Invariant externe manquant de Pause, sans confusion avec RX RESOURCES

Le callback `KvpPause` décide pending sous send_lock, affecte pause_pending,
relâche le lock puis retourne PENDING. Le dernier effet peut produire un ticket
de Pause après cet unlock. Le worker `KvpTrialLinkPauseWorker` peut alors appeler
NdisMPauseComplete sans disposer d'un événement attestant le **retour physique**
du callback. Le premier invariant manquant est donc un happens-before réel :

```text
retour de MiniportPause à NDIS avec PENDING
    avant toute complétion de cette requête par NdisMPauseComplete
```

Un flag posé avant return ou une file de worker ne témoigne pas de ce retour.
Une attente synchrone impose une autre preuve d'absence de réentrée/dépendance
sur la pile d'indication ou de SendComplete ; elle n'est pas introduite ici.
Sans cette preuve, modifier seulement l'activation du propriétaire rendrait
possible une indication Connected et son drainage dans un cycle non qualifié.

Les pages Microsoft ont été relues ce tour :
[MiniportPause](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nc-ndis-miniport_pause)
impose le drainage des sends, des appels d'indication RX et des NBL conservés,
le rejet des nouveaux sends, et exclut les autres opérations PnP pendant
Pausing. [NdisMPauseComplete](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nf-ndis-ndismpausecomplete)
décrit la complétion après retour PENDING ; ces formulations ne justifient pas
une complétion concurrente avant retour physique.
[MiniportHaltEx](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nc-ndis-miniport_halt)
indique l'absence de sends/OID outstanding à Halt. Aucun test ne doit inventer
un Halt pendant Pausing ou avec ces demandes outstanding et l'appeler preuve
d'une vulnérabilité Windows.

Le chemin `KvpRxIndicateCopy` met **NDIS_RECEIVE_FLAGS_RESOURCES**. Selon
[NdisMIndicateReceiveNetBufferLists](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nf-ndis-ndismindicatereceivenetbufferlists),
le miniport reprend le NBL dès le retour de cet appel, sans callback
MiniportReturnNetBufferLists. Le code libère alors NBL, MDL et copie. Sa future
réservation RX et ses ressources doivent couvrir **cet appel jusqu'au retour**,
sans attendre KvpReturn. Le stub KvpReturn actuel n'est donc pas en soi le
blocage de ce régime RESOURCES. Retirer ce flag exigerait en revanche une vraie
comptabilité des NBL rendus avant leur libération et avant PauseComplete.
Cette distinction ne résout pas l'ordre physique PENDING/PauseComplete.

### Deux hypothèses nouvelles testées, sans succès d'admission simulé

1. **Absence de sortie partielle KVL0 sur refus.** Le vrai dispatch C est
   compilé par `security_trial_data_closed_test.sh` avec ses modules de bail,
   session, binding et registre. Le test ajoute 48 combinaisons : tailles de
   sortie 0/1/32/72/79/80/81/96, dans six états (bail vivant, demandeur refusé
   sur le même handle, KVX1 en drainage, échéance atteinte, CLEANUP terminé,
   Pause/Restart sur ancien fichier). Il exige échec, Information=0, buffer
   METHOD_BUFFERED et canaris inchangés et zéro appel à Prepare. L'expiration
   inspectée ferme phase/bail/publication ; la course KVL1/CLEANUP préexistante
   reste exercée. Le SID est ici une doublure autorisée/refusée, pas un token OS.
2. **Le worker ne prouve pas le retour PENDING.** `trial_pause_link_test.py`
   extrait les fonctions réelles Pause/WorkFinish/Drained/Worker. Son nouveau
   cas déclenche le dernier drainage à l'unlock qui suit la décision pending,
   puis fait exécuter le worker immédiatement par le scheduler double. Résultat
   observé : PauseComplete=1 **avant** le retour C, puis PENDING est retourné.
   Le stockage adaptateur reste vivant ; aucun Halt, aucun effet de données ni
   Connected n'est inventé. C'est un contre-exemple de l'argument « le worker
   suffit », pas la preuve que Windows autorise cet ordonnancement.

Ces deux commandes passent sous GCC utilisateur avec ASan/UBSan et -Werror,
sans diagnostic. Le test candidat hors DATA_TRIAL passe aussi après extension
de la fixture. Le banc antérieur `trial_pause_late_send_review.py` confirme son
observation synthétique distincte (PauseComplete avant SendComplete d'un send
tardif rejeté, contexte maintenu vivant) ; il ne constitue toujours pas une
qualification de Halt ou d'ordonnancement NDIS réel.

Le test des sources réelles `kvp_service_auth_lab.c` + `service_auth_lab_test.c`
passe avec les stubs control : mauvais thread malgré même processus, contexte
processus différent, KernelMode, IRQL et résultats SeAccessCheck contradictoires
refusés, capture/libération et verrouillage du sujet appariés. Il vérifie le
mécanisme de contrôle source, pas l'identité d'un service installé.

Régressions complémentaires passées : `link_owner_tuple_test.py` (12 scénarios
KVR1/tuple/effets), `readiness_contract_trial_test.sh`, `link_owner_wiring_test.py`,
`link_guard_wiring_test.py`. Le test d'effets antérieur emploie un état actif
injecté uniquement pour éprouver ses jetons ; il n'est pas une admission KVL1.
Son refus de numéro incorrect et des copies/doubles libérations ne remplace pas
la qualification d'un **ancien ACK réel** : aucun KVL0 n'existe, et KVL1 72 ne
contient pas de numéro d'admission. Le rejeu d'un ancien numéro reste à éprouver
sur les futurs ponts d'effets et le cycle réadmission, avant leur activation.

### Ordre exact de la suite, sans gardes provisoires

Le contrat `windows/driver/KVL1-ACK-RESERVATION-LAB.md` a été actualisé pour ne
plus présenter le KVR1 préparé et le contrôle périodique comme absents. Il fixe
l'ordre de dépendance suivant :

1. Qualifier/résoudre Pause et la durée de vie des callbacks sous les vraies
   garanties NDIS, sans worker/délai comme preuve du retour physique.
2. Sous gates fermés, raccorder les réservations typées et leurs pins à TX
   natif, TX_PULL, RX_PUSH puis staging/retraite/worker RX. Même tuple/numéro à
   l'effet final ; rendre fichier/session avant les callbacks réentrants.
3. Garder l'effet RX jusqu'au retour de l'indication RESOURCES ; qualifier les
   libérations TX après SendComplete. Si le régime RX change, livrer d'abord
   les retours NBL correspondants. Ne pas attendre un Return qui n'a pas lieu.
4. Étendre le commit KVR1 aux propriétaires activés et effets vivants, avec
   délais/planchers communs et drainage sans renaissance. Éprouver anciens
   numéros, révocation, expiry, renouvellements et CLEANUP concurrents.
5. Prévalider le profil/capacité versionné, sujet effectif, entrée 72 et sortie
   80 puis commettre propriétaire/admission et ACK complet dans la transaction
   commune. Pas d'allocation faillible après commit, pas d'ACK de préparation.
6. Lever les hard-deny uniquement dans ce profil cohérent et qualifié. Puis
   prouver les trames réelles au travers des composants autorisés ; copie en
   queue, SendComplete local et TX_PULL restent distincts de livraison distante.

### Périmètre de livraison

Changements limités au contrat driver, deux fixtures de tests et cette preuve.
**Aucun C/H/inc exécuté par le pilote n'est modifié**, ni projet ni package.
Leur comparaison avec l'intégration `dc0de1e` est vide (tests exclus), commande :

```text
git diff --exit-code dc0de1e -- 'windows/driver/*.c' 'windows/driver/*.h' 'windows/driver/*.inc' ':(exclude)windows/driver/tests/**'
```

Le build EWDK acquis reste une preuve sur les sources intégrées signalées,
sans nouvelle qualification runtime déduite du commit de tests/documentation.
Aucun nouveau build lancé, aucun codec ou capability actif ajouté, aucun
changement client, INF/package, main, branche intégrée ou documentation générale.
Aucune VM, campagne QUIC, signature, installation ou charge de pilote.

## Étape 2 — effets typés raccordés sous gates fermés, 3 novembre 2026

Parent exact du worktree A : `0a3dd85134e8b6ea6d2d0aba440f65450505b2ce`,
intégré comme `459441ec30eca121b4d133754b202bde4f66ab6b`. Le présent code est
un **raccordement préparatoire**, pas une qualification du cycle de vie NDIS.
KVL1/ACK/Admit, TX/RX et Connected ne sont pas ouverts. Aucun nouveau WDK.

### Référence commune, identité et pin

`KVP_TRIAL_EFFECT_LAB` possède une référence typée du propriétaire, un numéro,
le tuple complet et une référence PnP indépendante acquise avant les locks de
transaction. Le stockage ne bouge jamais pendant sa propriété par le noyau.
Il ne conserve aucun rundown fichier/session au travers des callbacks ; les
adresses de fichier/session dans le tuple deviennent des **identités opaques**,
jamais des pointeurs à déréférencer dans Release/Dispose.

La capture prend binding → registry → session → lease → send_lock → owner,
revalide la publication/claim/epoch/bail et réserve le propriétaire exact.
Une saturation des slots ou un refus non terminal rend le pin temporaire.
Une expiration/recul/fermeture détectée à la lecture finale du propriétaire
est remontée comme terminale et scelle bail/phase/publication sous les mêmes
protections extérieures. La préparation inactive ne permet aucune réservation.

`EffectCurrent` ne crée pas de nouvelle référence : c'est la continuation
d'une réservation déjà comptée. Il prend registry → session courante → lease
→ send_lock → owner, sans reprendre de binding après CLOSE. Il ne déréférence
la session que si elle est encore l'association publiée, protégée contre
Forget/destruction par registry. Il compare ensuite tuple/numéro et le jeton
privé, puis relit l'horloge juste avant l'effet final. Une fermeture peut donc
retirer la publication sans attendre sa propre pile d'indication.

**Propriété exclusive : Current/utilisation ne sont jamais concurrents de
Release/Dispose sur le même stockage.** Un double Release peut être concurrent
si le stockage reste vivant jusqu'aux deux retours. InterlockedExchangePointer
attribue alors une seule fois le droit de toucher le propriétaire et de rendre
le pin. Une copie dont l'adresse propriétaire est différente est refusée sans
toucher l'original. Dispose est réservé au propriétaire privé unique et libère
le heap seulement après Release réussi.

Les erreurs ordinaires d'allocation, de staging, de capacité, de génération,
de révocation et d'expiration drainent les références détenues. Une corruption
du jeton privé qui empêche de prouver sa libération garde stockage/pin en
quarantaine ; aucun décrément ou free forcé n'est inventé. Ce dernier cas
interne n'est pas une promesse de récupération ni d'absence de fuite après
corruption mémoire.

### Raccordement des producteurs et transferts

| Producteur | Propriété et fin de vie préparatoires |
| --- | --- |
| TX natif | Référence heap/pin pour la chaîne NBL, avant copie. Chaque copie porte tuple/numéro. Les références fichier/session sont rendues avant SendComplete ; effet/pin restent détenus jusqu'au retour du callback. Aucun NBL/NB n'est relu après SendComplete. Le compteur sends_active existant protège les derniers accès adaptateur après ce retour. |
| TX_PULL | Capture/revalidation typée, pop uniquement d'une copie portant le tuple/numéro courant. La référence heap est transférée au dispatch, au travers de IoCompleteRequest, après restitution des références fichier/session. Dispose après complétion ne déréférence plus le fichier, même si CLEANUP/CLOSE l'a détruit. Handoff local seulement, pas livraison distante. |
| RX_PUSH → stage | La référence heap/pin est transférée à un slot du propriétaire de retraite uniquement après StageTrial réussi. Incarnation/slot/serial imposent une prise unique. Le stage protège le propriétaire pendant la complétion de l'IRP ; une erreur garde la référence chez son appelant pour destruction ou la détache sous lock pour la libérer hors lock. |
| Retraite → worker | Le job conserve le ticket exact du stage. TakeTrial utilise TakeExpected : un worker ne peut pas prendre le frame d'un autre job. Le transfert détache atomiquement la référence du tableau vers le worker, sans copie de sa structure et sans déplacer son adresse. Seal ne peut ensuite la libérer concurremment de Current. |
| RX final | Revalidation avec la session actuellement publiée et le jeton capturé, puis indication. L'effet/pin et le work-ref adaptateur restent vivants jusqu'au retour RESOURCES. Dispose précède Release du ticket de retraite, WorkFinish puis WorkerRelease ; aucune référence de fichier/session ne traverse cette indication. |

Discard, échec de Commit, annulation d'un frame ready, Seal et prise worker
détachent sous le lock de retraite ; Release/Dispose s'effectue **hors** de ce
lock. TryFinish refuse un tableau d'effets non vide. Un worker dont Take échoue
annule son stage exact pour ne pas laisser son pin ready orphelin après expiry.
Les copies de ticket et Submit concurrents restent soumis aux serials/rotations
existants ; aucun chemin nouveau ne libère deux fois une même référence.

### Queue TX, révocation et changements de tuple

Le push NBL étiquette chaque copie nonpaged, sans conserver NBL/NB ni référence
de session. Le pop typé refuse toute trame non étiquetée ou de tuple/numéro
différent. Sur mismatch, il purge les copies et avance l'epoch de queue sous
son lock (épuisement = fermeture). Il ne remet rien au service et ne laisse
pas indéfiniment une ancienne tête bloquante. Clear/Close conservent la purge
sur révocation/changement de génération et l'invalidation du staging en cours.

La comparaison est stricte, deadline comprise. Un futur KVR1 activé qui change
la deadline pourra provoquer drop/purge des anciennes copies, pas un blocage
jusqu'à une purge extérieure. La politique de conservation lors de ce futur
renouvellement reste à qualifier ; le KVR1 actuel refuse/scelle un propriétaire
actif ou détenteur d'effets. Aucune détente de comparaison n'est ajoutée ici.

### Tests ciblés et limites de leurs hypothèses

`trial_effect_producers_test.py` compile les vrais modules C, le dispatcher et
les ponts miniport extraits, avec GCC/pthread/ASan/UBSan/-Werror. Il construit
d'abord un profil conservant les **corps source et gates originaux** : même
avec un propriétaire actif injecté dans le test, TX natif rejette, TX_PULL et
RX_PUSH refusent, KVL1 sortie 80 reste invalide et sortie zéro refusée.

Pour atteindre les branches inertes, un second exécutable remplace seulement
les deux constantes de gate dans des **copies temporaires**. L'activité du
propriétaire est injectée uniquement dans cette fixture, sans Admit, ACK,
Connected ni QUIC. Aucun de ces commutateurs n'existe dans le pilote compilé.
Ces sondes privées éprouvent les transferts locaux, pas une admission active
ou la permission d'installer/charger. Les 14 cas sont :

- `closed` : fermetures effectives du profil source, malgré l'injection locale.
- `tx` : le faux NDIS libère NBL/NB/bytes dans SendComplete ; CLEANUP/CLOSE
  réel du module contrôle est réentré pendant l'effet. ASan ne relève aucun
  accès au NBL ou au fichier après transfert/destruction ; pin/compteur finissent
  à zéro. La dépendance hypothétique d'un Halt sur cette pile est enregistrée,
  **sans appeler ni autoriser un faux Halt**.
- `txpull` : copie d'une ancienne admission sauvegardée, vraie fermeture/purge,
  nouveau fichier/KVA/claim/préparation avec numéro supérieur. Le test réinjecte
  délibérément cette vieille copie : refus et purge d'epoch, aucune remise.
  Une nouvelle copie courante est ensuite remise localement, avec CLOSE
  réentrant dans IoCompleteRequest et libération après destruction du fichier.
- `rx` : CLEANUP/CLOSE réentrant dans l'indication, jeton vivant et NBL RESOURCES
  encore possédé par NDIS pendant l'appel ; libération du NBL et du pin ensuite.
- `rx-close` : CLOSE dès la complétion RX_PUSH, avant Submit ; le stage et son
  pin drainent sans worker ni indication.
- `rx-expire`, `rx-pause`, `rx-revoke` : invalidation avant le callback en queue,
  aucune indication ; stage/effet/pins/work-ref finissent drainés. KVX1 rend BUSY
  tant que la retraite a son worker, sans attendre sa pile.
- `rx-alloc`, `rx-item` : échec du job puis échec du work item après capture du
  work-ref ; rollback des propriétaires et pins dans ces deux états distincts.
- `release` : copie refusée, deux Release concurrents avec une seule réussite ;
  capacité 32 puis capture refusée sans fuite de pin temporaire.
- `current-expiry-cleanup`, `current-rollback-cleanup` : suspension à la lecture
  finale sous owner, après observation du bail ; expiration ou recul, CLEANUP
  concurrent puis destruction du fichier, refus avant effet et Release ultérieur
  sur le stockage indépendant. Current et Release ne se chevauchent pas.
- `rx-order` : deux stages/jobs exécutés à l'envers ; chacun prend exactement
  sa trame, avec sa propre référence, sans vol du frame FIFO de l'autre.

La revue finale a décelé un vrai défaut du nouveau pont : il passait le plancher
capturé par l'effet au lieu du plancher fraîchement observé du bail. Un recul
101→100 entre les deux vérifications pouvait être accepté. Le nouveau test
`current-rollback-cleanup` a échoué sur cette version, puis passé après passage
du tuple courant sous lease.lock au contrôle propriétaire. Aucun succès de test
n'a été forcé. L'orchestrateur a également signalé à 02:57 Paris son exécution
indépendante des 14 cas, code 0 en 10,4 s, explicitement sans preuve Windows.

Régressions ciblées passées sur les sources modifiées : banc tuple/KVR1
`link_owner_tuple_test.py` (12 scénarios), `trial_admission_invariants_test.py`
(8), `security_trial_data_closed_test.sh` (dont 48 refus ACK et KVL1/CLEANUP),
`trial_link_revoke_gap_test.sh`, `link_owner_trial_test.sh`,
`readiness_contract_trial_test.sh`, tests Pause/link/late-send et raccordement,
`security_candidate_data_test.sh`, `security_worker_late_admission_test.sh`,
session/state/drain, RX detached/retirement/worker. Le modèle historique
`security_candidate_queue_isolation_test.sh` conserve son **contre-exemple
attendu** avec API non typée ; son code 0 n'est pas une preuve d'isolation.
Le chemin typé a sa vérification distincte ancien claim/numéro ci-dessus.
Pas de diagnostic ASan/UBSan final ; projet XML et git diff --check valides.

### Qualification NDIS toujours manquante, aucun gate provisoire

Les références file/session de la pile émettrice sont rendues avant
IoCompleteRequest et SendComplete ; la fermeture contrôle maîtrisée a été
testée. En revanche, si NdisMSendNetBufferListsComplete pouvait réentrer un
Halt destructif sur la même pile, Halt attendrait le pin/compteur qui ne sont
rendus qu'après ce retour : cycle d'attente. Le nouveau test le constate comme
dépendance, pas comme comportement autorisé ou observé sous Windows.

Les docs [SendComplete](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nf-ndis-ndismsendnetbufferlistscomplete)
et [MiniportSend](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nc-ndis-miniport_send_net_buffer_lists)
définissent le transfert des NBL ; [Halt](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nc-ndis-miniport_halt)
exclut les sends/OID outstanding. Ces pages relues ne suffisent pas ici à
démontrer l'absence du cycle de pile après la remise de propriété. De même,
le retour physique PENDING avant PauseComplete reste non qualifié. Aucun
Halt pendant Pausing/outstanding ni délai worker n'est inventé pour conclure.

Le RX reste RESOURCES : l'effet couvre l'appel d'indication jusqu'au retour,
puis le NBL est libéré ; aucun Return ultérieur n'est attendu. Les pins
indépendants protègent les accès ordinaires jusqu'au retrait PnP, sans rendre
ces réentrées NDIS sûres par simple assertion. CLOSE avant drainage confirmé
garde sa quarantaine existante, même quand les effets finissent ensuite.

La suite demeure : qualifier/résoudre Pause et les réentrées NDIS, étendre
KVR1 aux propriétaires activés, puis seulement admission/ACK/capacité cohérente.
KVL1 72 → sortie zéro refusée, KVL0 80 absent, Admit et données refusés, aucune
livraison distante revendiquée. Le service SID reste la frontière d'attestation.

### Remise

Changements limités à windows/driver/** et cette preuve existante. Nouveau
header d'effet ajouté au projet, aucun fichier client, package/INF, main,
branche intégrée ou documentation générale touché. Aucun WDK/VM/signature/
installation/chargement ou nouvelle campagne QUIC. Le build dc0de1e antérieur
ne compile pas ces nouvelles sources : WDK MISSING_FOR_CURRENT_SOURCES jusqu'au
build exact par l'orchestrateur après intégration. Le code reste préparatoire.

## Revue bornée après d66a40c : Halt, SendComplete et retour de Pause

Jalon du 3 novembre 2026, branche/worktree `p10-final-ndis-03`, parent
`d66a40c7831a28603c6a39acd2ca9241115a5fbd`. L'orchestrateur signale son
intégration `620e8b0fd6835e1fb2bb0d04f8da435a4b85e381` et le build exact réussi.
Cette revue ne relance aucun WDK et ne vérifie pas le paquet en VM. Elle ne
modifie aucun source du pilote : seuls le diagnostic présent et les deux
fichiers du test `trial_pause_late_send_review` changent. Les trois fichiers
session/link-owner/control réservés à l'orchestrateur restent intacts.

### Contrat officiel relu et portée du risque Halt

Les pages Microsoft Learn ont été consultées ce tour :

- [Miniport Adapter States and Operations](https://learn.microsoft.com/en-us/windows-hardware/drivers/network/miniport-adapter-states-and-operations)
  place MiniportHaltEx dans la transition Paused vers Halted ; les autres cases
  d'événement/état sont invalides. La page
  [Adapter States of a Miniport Driver](https://learn.microsoft.com/en-us/windows-hardware/drivers/network/adapter-states-of-a-miniport-driver)
  décrit également cette transition.
- [MiniportPause](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nc-ndis-miniport_pause)
  exclut Halt et les autres opérations PnP pendant Pausing, exige le drainage
  des sends/indications et le rejet immédiat des nouveaux sends. Elle autorise
  les opérations PnP une fois Paused.
- [MiniportHaltEx](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nc-ndis-miniport_halt)
  exclut les requêtes send/OID outstanding à l'entrée de Halt. Sa formulation
  générale sur l'appel possible après Initialize réussi ne doit pas effacer
  les préconditions d'état précisées ci-dessus.
- [MiniportSendNetBufferLists](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nc-ndis-miniport_send_net_buffer_lists)
  rend les NBL/NB et ressources du protocole inaccessibles dès l'appel de
  [SendComplete](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nf-ndis-ndismsendnetbufferlistscomplete).
  Ce transfert de propriété ne démontre pas, à lui seul, le droit de rappeler
  Halt pendant la pile de complétion.

**Conclusion conditionnelle de source, pas qualification Windows :** pour un
TX compté par `KvpSend`, `sends_active` reste non nul pendant SendComplete et
jusqu'après la libération de son éventuel effet détaché. Une Pause concurrente
ne peut donc ni rendre SUCCESS ni réclamer sa dernière complétion pendant cet
appel. Avec une transition Pause conforme, l'adaptateur n'est pas encore
Paused et un Halt sur cette pile contredirait le contrat d'état. Le cycle
« Halt attend le compteur/pin de son propre SendComplete » reste une dépendance
hypothétique ; il n'est pas un deadlock Windows démontré par la fixture de
d66a40c. Ce résultat réduit la réserve précédente : l'absence de preuve dans
les seules pages SendComplete/Halt n'est pas une preuve de réentrance permise.

Les nouveaux sends rejetés après `stopping` ne sont pas comptés. Ils peuvent
exister en Pausing ou en Paused. Avant leur complétion, la précondition
officielle send-outstanding exclut Halt ; après SendComplete, leur chemin
`!tracked` retourne sans toucher l'adaptateur et n'a pas d'effet/pin détaché.
Le test historique conserve volontairement le stockage lorsque PauseComplete
précède un tel rejet : il ne fabrique ni Halt destructif avec un send
outstanding, ni UAF Windows. Cette protection ne remplace pas une preuve de
drainage correct de Pause vis-à-vis de tous les callbacks tardifs.

### Fenêtre précise qui subsiste, y compris sans worker et gates fermés

Le sentinel de `KvpPause` protège la révocation et les accès à l'adaptateur,
mais pas le retour physique du callback. Le chemin suivant existe dans les
fonctions C extraites, sans changer de gate :

1. Un TX a pris son compteur avant `stopping`, sans session admise ; il sera
   rejeté. Le double le suspend après le premier déverrouillage de send_lock.
2. Pause positionne stopping, termine la révocation et draine immédiatement
   sa référence de lien inactif. Le TX reste le seul compteur après retrait du
   sentinel. Pause publie `pause_pending=TRUE` sous send_lock.
3. Après le dernier déverrouillage, avant l'instruction de retour PENDING, le
   double reprend le TX sur l'autre thread. Il rejette le NBL, appelle
   SendComplete, puis retire son compteur seulement après le retour de cet
   appel. Pendant SendComplete, la sonde constate compteur 1, Pause encore
   pending et aucune PauseComplete ; elle n'injecte aucun Halt.
4. Le compteur passe à zéro ; **KvpSend appelle directement NdisMPauseComplete**.
   La sonde observe ensuite le retour physique PENDING du callback Pause.

La branche worker de `KvpTrialLinkPauseDrained` n'est donc pas l'unique point
à qualifier. Le même contrat doit couvrir la complétion directe du dernier
TX et les tickets des workers RX. Un délai ou un nouveau flag écrit avant
`return` ne prouve pas qu'un autre processeur voit le retour effectif.

[NdisMPauseComplete](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nf-ndis-ndismpausecomplete)
décrit la complétion lorsque MiniportPause a retourné PENDING ; les pages
relues ne donnent pas de permission explicite pour l'appeler avant ce retour
physique. **Plus petit invariant manquant :** une garantie NDIS applicable
qui accepte/sérialise cet ordre, ou une stratégie de complétion démontrant
que tous ces appels suivent réellement le retour PENDING. La fixture confirme
l'absence de barrière dans le C ; elle ne caractérise pas l'ordonnanceur NDIS.
Les gates fermés ne sont pas une démonstration que cette fenêtre est
inatteignable : le cas ciblé utilise un TX rejeté et un propriétaire inactif.

### Validation ciblée et décision

Commande exécutée une fois sous WSL Ubuntu-26.04 :
`python3 windows/driver/tests/trial_pause_late_send_review.py`.
GCC C11/pthread/-Werror/ASan/UBSan ; code 0, aucun diagnostic sanitizer.
Le script conserve le cas tardif existant puis lance le nouveau cas
`tracked-before-return` dans un processus distinct, avec délais maximaux
bornés pour compilation/exécution. Il extrait les fonctions courantes sans
modifier les constantes de gate et affiche :

```text
OBSERVED LAB_ONLY: PauseComplete=1, late SendComplete=0, OID access still pending
LAB_ONLY: late TX rejected once; adapter kept alive; Windows scheduling NOT TESTED
OBSERVED LAB_ONLY: counted TX DIRECT PauseComplete before physical PENDING return; original gates closed
LAB_ONLY: no Halt injected during Pausing; Windows scheduling NOT TESTED
```

SHA-256 du `ndis_skeleton.c` inchangé :
`e5b38d0372ade743c80c363e20ba0f9f6faf46b46846b34fd98cf02e3d8fb315`.
La batterie des producteurs déjà passée n'est pas relancée : aucune nouvelle
hypothèse sur leurs transferts n'est introduite.

Aucune correction comportementale minimale n'est justifiée par cette revue :
rendre le compteur/effet avant SendComplete autoriserait une fin de Pause
avant sa complétion et affaiblirait le drainage ; attendre synchroniquement
dans Pause demanderait de démontrer l'absence d'attente sur une pile réentrante
nécessaire au drainage. Déplacer l'appel dans un worker ne règle pas le retour
physique. Aucune de ces substitutions n'est appliquée.

Ordre requis avant ouverture : résoudre/qualifier le contrat de Pause pour
les trois émetteurs de complétion ; confirmer le drainage tardif et les points
terminaux sans accès adaptateur après transition Paused/Halt ; seulement
ensuite achever KVR1 actif et la transaction globale KVL1/ACK/effets. Les
changements KVR1/KVL1 restent au chantier orchestrateur. KVL1/ACK/Admit/data et
Connected restent refusés dans ce worktree ; aucune capacité positive ni
preuve QUIC noyau n'est ajoutée. Aucun WDK, VM, signature, installation,
chargement ou changement de branche intégrée n'est effectué.
