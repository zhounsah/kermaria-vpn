# Agent A — intégration NDIS 03, LAB_ONLY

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
