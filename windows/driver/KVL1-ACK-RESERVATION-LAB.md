# KVL1 : contrat cible ACK et réservation — LAB_ONLY, non activé

Ce document fixe une proposition minimale pour le noyau et le service. **Il ne
décrit pas un protocole actif : le dispatch actuel exige toujours une sortie
KVL1 de taille zéro et refuse toute admission. Aucun ACK décrit ici n'est émis,
aucun capability bit ne l'annonce et aucun gate provisoire n'est ajouté.** Une
demande avec une sortie de 80 octets reste invalide dans le pilote actuel.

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
bail → propriétaire. Le commit vérifie, sous ces protections, liaison ouverte,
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

- `KvpLinkOwnerTrialAdmit(owner, deadline)` n'a ni tuple ni attestation liée au
  fichier ; il refuse toujours. Les effets RX ne réservent que son compteur,
  sans jeton du propriétaire commun ni revalidation atomique du bail.
- KVR1 renouvelle le bail mais ne met pas atomiquement à jour le propriétaire.
  Le timer tient `owner.lock` : l'étendre pour acquérir ensuite le registre
  inverserait l'ordre registre → propriétaire déjà utilisé par la révocation.
  Il faut un passage en deux étapes protégé par l'instance, avec revalidation du
  tuple/numéro/deadline sous l'ordre commun, jamais une acquisition inversée.
- Le retour physique PENDING et la complétion de Pause n'ont pas de contrat de
  durée de vie démontré ici. Ajouter un worker ou un délai ne fournit pas cette
  preuve ; une attente synchrone peut créer une dépendance de réentrée.
- Les callbacks Windows actifs et leurs durées de vie ne sont pas qualifiés
  par un build WDK. Le build intégré 8fab717 est acquis, pas cette qualification.

Le correctif de cette reprise ferme une lacune préalable : le Stop du fichier
DATA_TRIAL révoque désormais la session associée et le propriétaire **avant**
l'attente de rundown, sous les verrous liaison → registre → session → bail et
propriétaire, sans nouvelle référence ni attente sous ces spinlocks. Le vrai
propriétaire commun et l'ACK restent à développer et à qualifier. Les gates
restent fermés ; aucun autre motif de « preuve QUIC noyau » n'est exigé.
