# KVL1 : contrat cible ACK et réservation — LAB_ONLY, non activé

Ce document fixe le contrat cible du noyau et du service. **Le dispatch exige
une sortie KVL1 de 80 octets, mais refuse l'admission car aucune attestation
TX/RX ne peut mettre `pumps_ready` à un. Aucun ACK positif n'est émis et aucun
capability bit ne l'annonce.** Une demande avec sortie zéro est invalide. Les
commits `ee66c02` et `b14808b` préparent le commit du propriétaire, le
renouvellement actif et l'encodage ACK. `61210d4` ajoute `KVB2`/`KBR0` : un
bind de récupération exclusif sur le même FILE_OBJECT, lié au LUID, à la
génération, à l'instance et à la MAC. Un claim encore détenu par l'ancien
propriétaire, un lien non drainé ou CLEANUP concurrent entraînent un refus.
Cette préparation ne donne aucune preuve de pompe QUIC ni de tunnel Windows.
`9732d9b` refuse aussi KVA1 réentrant pendant la transaction KVB2.
`fc97886` ajoute KPR1/KPC1 : les deux réservations logiques peuvent être
enregistrées avant KVL1, sur le même fichier, claim, bail, epoch et génération.
KPC1 est terminal pour ce fichier. Le masque ne prouve pas la durée de vie des
workers et n'autorise ni ACK ni données ; `pumps_ready` reste zéro.

## Frontière de confiance

Le service autorisé par le SID contrôlé dans `KvpServiceIrpAllowedLab` est le
courtier de confiance. Il vérifie QUIC/mTLS, la politique signée, l'admission
KVP3 et l'état réel des pompes TX/RX. Le noyau vérifie le demandeur effectif à
chaque IOCTL, le FILE_OBJECT lié et les identités locales ; il ne valide pas
QUIC et aucun bit du message ne constitue une preuve cryptographique noyau.

L'attestation du service porte sur **les deux pompes de la même session et de
la même génération**. Un entier fourni dans le message ne prouve pas le SID.
Un handle dupliqué ne dispense jamais du contrôle du sujet effectif. Le service
doit révoquer dès qu'une condition disparaît et renouveler le bail uniquement
tant que ces conditions subsistent. Sans notification du service, le noyau ne
peut pas promettre une détection instantanée d'une pompe bloquée : l'échéance du
bail constitue la borne de l'attestation, avec admission vérifiée à chaque effet.

## Layout cible minimal

Entrée KVL1 existante de 72 octets, inchangée : header `KVL1`, version 1 à 4,
trois zéros à 5 ; LUID/génération PnP/epoch u64 LE à 8/16/24 ; nonce brut de
16 octets à 32 ; ID KVP3 brut de 16 octets à 48 ; flags u32 LE exactement 7 à
64 ; quatre zéros à 68. Les masques 1/2/4 attestent respectivement QUIC, TX et RX.
Les sélecteurs et les deux identifiants doivent être non nuls.

ACK cible **80 octets**, sérialisation par offsets, sans layout de struct C :

| Offset | Taille | Champ |
| --- | --- | --- |
| 0 | 4 | ASCII `KVL0` |
| 4 | 1 | Version 1 |
| 5 | 3 | Réservés nuls |
| 8 | 8 | LUID u64 little-endian |
| 16 | 8 | Génération PnP u64 little-endian |
| 24 | 8 | Epoch de disponibilité u64 little-endian |
| 32 | 16 | Nonce du bail, octets opaques |
| 48 | 16 | ID KVP3 attesté par le service, octets opaques |
| 64 | 8 | Deadline effective du bail, u64 LE, ticks de 100 ns d'horloge d'interruption |
| 72 | 8 | Numéro d'admission noyau u64 LE, non nul, jamais réutilisé dans cette instance |

Le futur handler ne pourrait rendre `STATUS_SUCCESS, Information=80` qu'après
commit de l'admission. Aucun ACK « prepared » ou « presque prêt » ne doit avoir
cette forme. Toute erreur rend Information=0 sans ACK partiel. Le buffer de
sortie, la syntaxe et les prérequis doivent être validés avant le commit ;
aucune allocation faillible ne doit suivre celui-ci. Ce profil doit être annoncé
explicitement par une capacité versionnée avant utilisation par un client.
Le profil actuel KVL1 sortie zéro reste refusé ; KVE1/KVE0 reste 24→32.

L'ACK autoriserait seulement l'admission à l'instant du commit, sans rendre le
bail immortel ni prouver la livraison d'une trame. Une révocation ou expiration
peut le périmer avant son retour au service. Le service conserve le même
FILE_OBJECT pour les données, recoupe la session et la génération, et ne déduit
pas la visibilité du lien NDIS d'un simple succès d'IOCTL. Les compteurs de
copies et remises au service restent distincts des livraisons distantes.

## Transaction et réservation requises avant toute implémentation active

Le propriétaire, alloué avec l'adaptateur avant publication PnP, doit conserver
le tuple FILE_OBJECT/session opaque, revendication, LUID, génération PnP,
epoch, nonce, ID KVP3, flags attestés, deadline et numéro d'admission. Aucun
changement de session sur un propriétaire encore réservé n'est permis.

L'ordre commun de verrouillage doit rester liaison → registre → session →
bail → send_lock → propriétaire. Le commit vérifie, sous ces protections, liaison ouverte,
revendication exacte, session publiée ACTIVE, absence de barrière de révocation,
epoch et bail courants, adaptateur RUNNING et deux pompes attestées par le service
SID. Le numéro d'admission ne doit jamais boucler : épuisement = refus.

Une répétition du tuple exact pourrait rendre le même ACK tant qu'il est
courant ; elle ne doit pas créer un nouveau propriétaire. Un autre ID KVP3 ou
une reconnexion exige révocation, drainage puis nouveau fichier/bail. Cette
restriction évite qu'un ancien KVK1 du même FILE_OBJECT soit attribué à une
nouvelle session : KVK1 ne contient aujourd'hui que la génération PnP, pas le
numéro d'admission. Elle doit être imposée côté noyau, pas déduite du client.

Chaque TX natif, TX_PULL, RX_PUSH et worker RX doit réserver le même propriétaire
pour le même tuple, avec échéance contrôlée au moment de l'effet. La réservation
doit être comptée et porter un jeton privé non copiable, avec numéro unique,
pour refuser double libération et jetons d'une ancienne admission. La référence
PnP et la référence de travail protègent son stockage jusqu'à la dernière
utilisation. Une lecture IsReady ou un compteur RX sans identité ne suffit pas.

Les références session/fichier doivent être rendues avant les callbacks NDIS
susceptibles de réentrer CLEANUP. La réservation d'effet, indépendante du fichier,
reste vivante jusqu'au retour de l'indication RX ou de la complétion TX ; sa
libération ne déréférence jamais une session détruite. KVX1 rend BUSY si ces
effets subsistent, au lieu d'attendre sa propre pile. CLEANUP ferme d'abord les
nouvelles réservations, puis draine ; sa réussite n'est pas un ACK de lien drainé.

Pause/Halt/retrait/shutdown ferment le même propriétaire. Aucun renouvellement
ne doit ressusciter une admission fermée. KVR1 doit comparer l'ancienne deadline
et modifier bail et propriétaire dans la même transaction. Le timer doit
invalider l'admission sans dépendre d'un nouvel IOCTL. Les indications NDIS
restent hors spinlocks et sont sérialisées, Connected précédant éventuellement
Disconnected si une invalidation survient pendant son appel.

## Écarts concrets qui empêchent l'ouverture actuelle

Acquis KVR1 : source `287d5f1`, intégrée `dc0de1e` le 3 novembre 2026 et
compilée EWDK selon l'orchestrateur. La reprise après `0a3dd85` (intégré
`459441e`) raccorde maintenant les effets **à titre préparatoire sous gates
fermés**, sans nouveau WDK ni qualification des callbacks.

- Le propriétaire conserve maintenant le tuple complet et un numéro de
  préparation idempotent. Les références typées TX/RX refusent un tuple
  seulement préparé. Les branches TX natif, TX_PULL, RX_PUSH et worker sont
  raccordées aux mêmes références numérotées et pins indépendants. Le stage
  transfère une référence à adresse stable, le worker prend son stage exact
  et revalide avant indication, sans conserver de référence fichier/session.
  Ce raccordement est éprouvé par sondes privées, **pas activé** dans le pilote.
- KVR1 possède désormais un commit commun bail/propriétaire/tuple et leurs
  planchers d'horloge, y compris pour le propriétaire actif avec effets.
  Le timer contrôle la publication hors owner.lock, puis revient sous l'ordre
  commun pour fermer. Le renouvellement actif rend les anciens effets périmés ;
  la qualification de leur drainage sous NDIS Windows reste nécessaire.
- TX natif force `tx_ready=FALSE` en DATA_TRIAL ; TX_PULL/RX_PUSH sont refusés
  par l'argument noyau constant FALSE du preflight dans le dispatch. Les copies
  TX sont étiquetées tuple/numéro et un mismatch purge l'epoch de queue sans
  remise de trame. Ces gardes restent nécessaires malgré le raccordement.
- La sentinelle et les queues terminales sans accès au contexte ont une preuve
  locale renforcée par l'audit du 3 novembre. L'acceptation de la complétion
  anticipée et le cycle de vie sous NDIS réel restent à qualifier. Ajouter un
  worker ou un délai ne prouve pas un ordre de retour ; une attente synchrone
  peut créer une dépendance de réentrée.
- KVL1 prépare une transaction d'admission et un ACK KVL0 de 80 octets, mais
  `pumps_ready` reste toujours zéro. `KVB2` peut établir `recovery_ready` sur
  le fichier propriétaire exact, après claim exclusif et contrôle du drainage
  du lien. Le SCM utilise encore `UnavailableKernelRecoveryFenceLab` et
  `UnavailableKernelReadinessGateLab` ; aucun KVB2 n'est envoyé par son entrée
  réelle. L'ancien `Admit(owner, deadline)` refuse ; le commit exact nouveau n'est accessible
  que dans le chemin préparé inerte et les tests. Le profil ACK n'est annoncé
  par aucune capacité ; le service SCM refuse toujours sa reprise.

Le Stop du fichier révoque avant son attente de rundown. Le succès KVR1 sur
préparation et cette fermeture ne suffisent pas à garantir le cycle de vie
d'un effet après un ACK. Aucun nouveau motif de « preuve QUIC noyau » n'est
exigé : le service SID reste bien la frontière de confiance de l'attestation.

## Ordre nécessaire avant KVL0 et ouverture des données

1. **Qualifier le transfert de Pause.** L'[audit expert du 3 novembre](../../docs/AUDIT_NDIS_PAUSE_2026-11-03.md)
   retire l'exigence non établie d'un happens-before entre retour physique
   PENDING et NdisMPauseComplete. Conserver la sentinelle, la décision irréversible
   sous send_lock, le drainage et la complétion unique sans accès terminal au
   contexte. Le test DATA_TRIAL avec contexte empoisonné passe ; il ne garantit
   pas l'acceptation de l'ordre par NDIS. Effectuer la validation Windows ciblée
   décrite dans l'audit, sans délai arbitraire ni attente réentrante. Vérifier
   Halt avec les garanties NDIS, sans inventer un Halt pendant Pausing ou avec
   send ou OID outstanding. Les gates de données restent fermés jusque-là.
2. **Raccorder les effets sous gates fermés.** Créer les ponts validant la même
   session/claim/epoch/nonce/KVP3/deadline/numéro sous l'ordre commun, avec jeton
   typé et pin d'adaptateur indépendant. Pour TX natif, réserver avant copie et
   garder l'effet jusqu'au retour de SendComplete en ayant rendu les références
   fichier/session avant le callback. Pour TX_PULL, réserver le propriétaire
   exact et vérifier l'appartenance de la trame à cette admission jusqu'au pop
   et à la remise au service. Pour RX_PUSH, propager l'identité à travers le
   staging, la retraite et le worker ; revalider/réserver à l'effet final après
   libération des références fichier/session, sans acquérir un ancien tuple à
   partir d'un simple pointeur de session détruite.

   Le code préparatoire de cette étape est désormais raccordé. Son objet
   `KVP_TRIAL_EFFECT_LAB` est mono-propriétaire : Current/utilisation ne sont
   jamais concurrents de Release/Dispose ; seul un double Release sur stockage
   encore vivant est toléré et sérialisé. Les échecs ordinaires de staging,
   worker et allocation drainent la référence et le pin. Une corruption de
   jeton privé conserve stockage/pin en quarantaine, sans libération forcée.
   Toute capture vérifie binding → registry → session → lease → send_lock →
   owner ; la continuation d'un effet existant ne reprend pas de binding après
   CLOSE et ne déréférence que la session actuellement publiée sous registry.
   La revalidation utilise le plancher du bail fraîchement observé, pas celui
   capturé antérieurement par l'effet.

   Une copie TX d'une ancienne admission est purgée, jamais livrée ni laissée
   bloquante en tête. Une deadline différente produit aussi cette purge/drop ;
   la politique de conservation des copies lors d'un futur KVR1 activé reste
   à qualifier. Les fermetures continuent de purger après drainage des
   producteurs. Ne pas confondre disparition du pin et droit de réadmission :
   CLOSE avant drainage du lien garde sa quarantaine existante.

   Le pin et le compteur d'adaptateur sont conservés à travers SendComplete.
   Un Halt synchrone sur cette pile, s'il était permis par NDIS, attendrait
   ces mêmes références. Les sondes vérifient CLEANUP/CLOSE maîtrisés et
   ownership NBL, **pas** l'absence de ce cycle NDIS. Ne pas ouvrir les gates
   tant que ce point et le retour physique PENDING ne sont pas qualifiés.
3. **Conserver le régime RX RESOURCES ou livrer le vrai retour NBL.** Dans le
   régime actuel, garder l'effet et les ressources jusqu'au retour de
   NdisMIndicateReceiveNetBufferLists ; le miniport reprend alors le NBL et le
   libère. KvpReturn n'est pas le drainage de ce chemin. Si RESOURCES est retiré,
   implémenter auparavant MiniportReturnNetBufferLists et sa comptabilité ;
   ne jamais libérer le NBL au simple retour d'indication dans ce régime.
4. **Étendre et éprouver KVR1 pour le propriétaire activé.** Même numéro,
   deadlines/planchers communs ; refs existantes drainables, nouvelles refs
   refusées sur révocation/expiration/Pause. Retraite/queue/numéros ne doivent
   pas permettre le mélange de générations. Tester revoke, ancien numéro,
   expiration entre contrôles, renouvellements concurrents et Cleanup réentrant.
5. **Commettre l'admission et son ACK ensemble.** Annoncer explicitement le
   profil versionné ; prévalider entrée 72, sortie 80, SID effectif, allocation
   et ressources avant tout commit. Sous l'ordre commun, lier l'attestation
   flags=7 au tuple exact et ouvrir le propriétaire seulement si tous les
   producteurs utilisent le contrat précédent. Sérialiser l'ACK complet après
   le commit, Information=80 uniquement pour ce succès ; toute erreur rend zéro
   sans préfixe d'ACK. Aucun ACK de préparation ni capability anticipée.
6. **Ne lever les gardes de données qu'après qualification de ces invariants
   et de leurs garanties NDIS**, dans ce même profil cohérent. La recette réelle
   exige ensuite une cible et des opérations explicitement autorisées. Une
   remise locale en queue, SendComplete ou TX_PULL n'est pas une livraison
   distante. La preuve Ethernet service/QUIC/serveur/miniport reste distincte.

Le profil actif dépend de ces étapes ; le codec seul ne constitue pas un
incrément d'admission sûr. Les tests et le diagnostic de cette reprise sont
dans `lab/evidence/phase10-realdata-trial/ndis-integration-03.md`.
