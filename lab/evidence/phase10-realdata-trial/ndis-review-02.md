# Revue NDIS indépendante 02 — TX tardif pendant Pause

Revue locale du 2 novembre 2026, vers 21:37 UTC. Base exacte :
`d8ff92056bdb8f9073e59be141a5afa495ba528d`.
Branche : `lab/p10-ndis-review-02`.
Worktree : `C:\Users\zhounsah\AppData\Local\KermariaVPN\BuildRuns\p10-ndis-review-02\source`.

**Résultat : aucun correctif du pilote.** Un nouveau diagnostic reproduit un
ordre précis entre TX tardif et complétion de Pause. Cet ordre ne prouve ni une
UAF, ni un bug Windows. Le contrat NDIS exclut notamment un Halt tant qu'un
envoi reste en attente. Les portes KVL1 et IOCTL DATA_TRIAL restent fermées.

## Périmètre et lecture

`AGENTS.md`, `backlog/LOTS_CODEX.md`, `docs/REPRISE_AGENT_PHASE10.md` et les
commits réels ont été consultés. Le worktree intégré était propre à `d8ff920`
au départ. Le travail utilise une branche et un worktree neufs ; aucun fichier
du worktree intégré ou de `main` n'a été modifié par cette intervention.
Les trois éléments RX non suivis de `main` sont hors périmètre.

| Chemin relu | Observation statique sur la base |
| --- | --- |
| `kvp_readiness_contract_trial_lab.c`, `kvp_control_device_lab.c` | KVL1 impose taille, version, réservés, flags, identifiants et nonce non nuls. Le handler compare le contexte lié et le bail via `KvpDataCandidateMatchReadinessTrial`, mais retourne toujours `STATUS_ACCESS_DENIED`. Le session ID KVP3 fourni par le service n'est pas authentifié par le noyau : la porte doit rester fermée. |
| Dispatcher et KVE1 | Contrôle du demandeur et acquisition d'une opération de binding avant requête ; KVE1 retourne un instantané périssable, sans admission. Les branches IOCTL `TX_PULL`/`RX_PUSH` DATA_TRIAL refusent explicitement l'accès. Cette lecture n'est pas un nouveau test du token Windows. |
| `KvpSend`, `ndis_queue_lab.c` | La file conserve des copies bornées des NB ; le callback complète la chaîne NBL sans la conserver. La réservation session/PnP est libérée avant `SendComplete`. Un TX arrivé après `stopping` n'ajoute pas de référence `sends_active`, mais incrémente encore les statistiques de rejet avant sa complétion. |
| `ndis_rx_worker_lab.c`, `kvp_rx_retirement_lab.c`, `ndis_receive_lab.c` | Le worker conserve un ticket PnP ; l'effet de lien entoure l'indication RX. `RESOURCES` permet la libération synchrone du NBL après retour de l'indication. Le ticket worker est libéré avant l'éventuelle complétion de Pause. Lecture statique uniquement pour ce chemin. |
| `KvpPause`, `KvpTrialLinkPauseDrained`, `KvpHalt` | Pause compte une sentinelle et une référence de lien. La dernière référence de lien peut produire un ticket de Pause puis un work item de complétion. Halt ferme l'admission, attend les envois comptabilisés, ferme la file, retire/drain l'instance, puis annule le timer et détruit les ressources. |

Ces chemins sont dans `windows/driver/`. Aucun test ancien n'a été relancé.
La course déjà connue « complétion avant retour PENDING » n'est pas le sujet
du nouveau test : **Pause a déjà rendu PENDING avant le lancement du TX**.

## Hypothèse nouvelle et expérience

Hypothèse : `sends_active == 0` pourrait être interprété à tort comme la preuve
que tous les corps de callbacks TX ont terminé, y compris les rejets tardifs.
Cela pourrait conduire un modèle de test à libérer l'adaptateur trop tôt.

Le diagnostic utilise les corps extraits sans modification de cinq fonctions
du fichier réel `ndis_skeleton.c` : `KvpAdapterCandidateWorkFinish`,
`KvpTrialLinkPauseWorker`, `KvpTrialLinkPauseDrained`, `KvpPause`, `KvpSend`.
Les macros candidat isolé et DATA_TRIAL valent 1. Les types, verrous, événements,
le callback du propriétaire de lien et toutes les API NDIS sont des doublures.
`ULONG` a explicitement 32 bits dans ce nouveau banc.

Ordre imposé avec mutex/condition, sans temporisation arbitraire :

1. `KvpPause` rend PENDING avec seulement sa référence de lien encore active.
2. Un thread entre dans `KvpSend` après `stopping=TRUE`. Il est suspendu juste
   après la libération initiale de `send_lock`, avant le rejet et l'accès OID.
3. Le thread principal déclenche le drainage du lien puis exécute le work item
   produit par les fonctions extraites.
4. Le faux NDIS reçoit `NdisMPauseComplete`, avec `sends_active=0`, tandis que
   le TX tardif n'a pas encore appelé `NdisMSendNetBufferListsComplete`.
5. Le test conserve l'adaptateur en vie et libère le thread TX. Celui-ci met à
   jour OID puis complète exactement une fois le NBL en `NDIS_STATUS_PAUSED`.
   Aucune session n'est acquise et aucune copie TX n'est autorisée.

Le faux propriétaire de lien annonce un callback encore en cours ; aucune
admission QUIC/KVL1 ou indication Connected n'est injectée. Le banc ne teste
pas l'implémentation réelle du timer.

## Commande et résultat observés

Depuis le worktree de revue, sur l'environnement local WSL Ubuntu-26.04 :

```powershell
wsl -d Ubuntu-26.04 -- bash -lc "cd '/mnt/c/Users/zhounsah/AppData/Local/KermariaVPN/BuildRuns/p10-ndis-review-02/source' && python3 windows/driver/tests/trial_pause_late_send_review.py"
```

Exécution unique du nouveau diagnostic : code **0**. Compilation C utilisateur
avec GCC `15.2.0`, Python `3.14.4`, `-Wall -Wextra -Werror -pthread` et
`-fsanitize=address,undefined`. Aucun diagnostic ASan/UBSan observé.
Il ne s'agit pas d'une compilation WDK.

Transcription de la sortie observée :

```text
OBSERVED LAB_ONLY: PauseComplete=1, late SendComplete=0, OID access still pending
LAB_ONLY: late TX rejected once; adapter kept alive; Windows scheduling NOT TESTED
SHA-256 ndis_skeleton.c: 1d8d1bd4a35e76a57cb673fb5140c35753782c0ec90fc0fefe8731b7192469a9
```

Le code 0 signifie que **l'ordre diagnostiqué a été observé**, pas que le
drainage Windows est validé. Le banc fige volontairement ce constat de revue ;
si l'ownership change, ses attentes devront être réexaminées. Il n'est pas
ajouté à la suite générale de qualification.

## Interprétation et décision

Fait prouvé localement : le compteur applicatif et sa complétion de Pause ne
couvrent pas ce TX tardif avant sa complétion. Il ne faut pas utiliser ce
compteur seul comme preuve que toutes les piles de callbacks ont disparu.

La [documentation Microsoft de MiniportPause](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nc-ndis-miniport_pause)
demande de rejeter immédiatement les nouveaux envois, y compris à l'état Paused,
et de terminer les envois en cours pour compléter Pause. Elle ne constitue pas
une preuve que l'ordonnanceur Windows produit exactement l'entrelacement du
banc.

La [documentation Microsoft de MiniportHaltEx](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nc-ndis-miniport_halt)
précise que NDIS ne l'appelle pas avec des requêtes d'envoi ou OID en attente.
**Une libération forcée par un faux Halt à l'étape 4 violerait cette garantie** :
elle ne démontrerait pas une UAF du pilote Windows. Après la vraie complétion
de son NBL, le TX tardif non comptabilisé retourne sans accès à l'adaptateur.

Conclusion de revue : risque de mauvaise interprétation du rundown local,
ordre concret reproduit, **bug Windows non établi**. Pas de changement de
`sends_active` ni d'ownership sur cette seule preuve. Une modification pourrait
changer les dépendances de complétion et doit d'abord reposer sur le contrat
NDIS précis, plutôt que sur un Halt arbitraire dans une doublure.

Le seul point technique proposé pour une prochaine qualification autorisée est
de tracer conjointement l'entrée/sortie des TX rejetés, leur `SendComplete`,
`PauseComplete` et l'entrée Halt, afin de déterminer si le contrat Windows
exige une comptabilisation supplémentaire. Ne pas répéter ce banc comme preuve
de cette propriété Windows et ne pas rouvrir KVL1 pour l'obtenir.

## Livrables et limites

- `windows/driver/tests/trial_pause_late_send_review.c` : scénario et assertions.
- `windows/driver/tests/trial_pause_late_send_review.py` : extraction, compilation
  utilisateur et exécution bornées ; temporaires supprimés automatiquement.
- Ce rapport : couverture, observation, contrat Microsoft et réserves.

Aucune source du pilote modifiée. Aucun accès aux VM du laboratoire, build WDK,
signature, installation, chargement, changement réseau ou mutation HOME.BZH.
Aucun changement de `docs/REPRISE_AGENT_PHASE10.md` ni
`docs/ETAT_IMPLEMENTATION.md` ; leur synthèse appartient à l'orchestrateur.
PnP, Driver Verifier, IRQL noyau, sécurité réelle du token, trafic Ethernet,
ARP/ICMP et tunnel A/B : **NON TESTÉS dans cette intervention**.
