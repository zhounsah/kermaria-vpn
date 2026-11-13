# DATA_TRIAL : exclusion pendant la révocation

## Arrêt système normal

Sur `NdisShutdownPowerOff`, `KvpShutdown` ferme maintenant le propriétaire du lien et dépublie/révoque la session candidate avant de revenir à NDIS. Le chemin `NdisShutdownBugCheck` retourne toujours immédiatement, car [Microsoft](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nc-ndis-miniport_shutdown) indique qu'il peut s'exécuter à IRQL élevé ; aucun appel NDIS ou attente n'y est ajouté. `KvpLinkOwnerTrialStop` est non bloquant. Le test de branchement statique et le test de refus DATA_TRIAL passent localement, sans build WDK ni test de l'arrêt dans une VM.

Ce mécanisme LAB_ONLY ne permet ni KVL1 ni Connected et n'ouvre pas TX/RX.
Il ajoute une barrière à l'instance, sous le verrou du registre, avant de
retirer la session publiée. Elle identifie l'ancienne session par son adresse
opaque et le numéro de revendication ; elle interdit une nouvelle revendication
et une nouvelle publication, y compris après retraite du propriétaire RX.
Pause et retrait posent également la barrière avant d'effacer la session.

KVX1 conserve la barrière après son ACK et CLEANUP ne la retire pas. CLOSE ne
la retire qu'après rundown des dispatchs et de la session, purge, retraite RX
DONE et vérification du lien déconnecté sans indication en cours. La comparaison
porte sur l'instance PnP exacte, l'adresse opaque de session et le numéro de
revendication. Si ces preuves manquent à CLOSE, la barrière reste posée jusqu'au
retrait de l'instance : une reconnexion est alors impossible. L'adresse conservée
est opaque et n'est jamais déréférencée après libération du fichier.

La vérification finale du lien sous le verrou du registre n'est défendable que
parce que `KvpLinkOwnerTrialAdmit` refuse actuellement toute admission. Une
activation future doit sérialiser l'admission et cette barrière sous ce même
verrou, puis lier effectivement l'instance, son epoch, le FILE_OBJECT et son SID,
le nonce et la deadline du bail, l'identifiant KVP3 et les pompes attestées par
le service de confiance. Le SID atteste les déclarations du service : il ne
constitue pas une preuve cryptographique noyau de QUIC ni de l'exécution continue
des pompes. La révocation doit fermer l'accès aux nouvelles opérations et
drainer les opérations déjà admises avant ACK ; l'expiration doit suivre le
même chemin sans trafic. Le timer, son rundown, l'ordre des indications et la
fin de Pause doivent être démontrés sur Windows avant d'ouvrir la garde.

Les tests à doublures contrôlent uniquement les chemins de code et le refus
conservateur. Ils ne prouvent ni IRQL, ni ordonnancement NDIS réel, ni trafic.
L'incertitude sur `NdisMPauseComplete` avant retour de `MiniportPause` subsiste.

Le worker RX DATA_TRIAL acquiert maintenant une référence d'effet sous le verrou
du propriétaire de lien avant l'indication NDIS, et la rend après son retour.
Une expiration, révocation ou Pause ferme cette admission. Tant qu'un effet est
actif, le timer diffère `Disconnected` et la notification de drainage Pause ;
l'ACK KVX1 ne constate pas non plus un lien drainé. Cela n'annule pas une
indication déjà commencée et ne démontre pas le respect exact de la deadline
par NDIS. KVL1 et le datapath restent fermés.

Pour lever le blocage, faire de l'admission une transaction tenant les verrous
binding -> registre -> session -> bail -> propriétaire de lien, avec SID du
service vérifié par le dispatch, identité KVP3 et génération stockées ; toute
nouvelle acquisition TX/RX et le worker doivent vérifier le même propriétaire.
La révocation doit fermer cette transaction puis attendre la retraite RX avant
ACK. Le timer doit sceller la même admission sans dépendre du trafic, tandis que
le renouvellement actualise atomiquement la deadline du propriétaire.

Sur Pause, le code actuel peut appeler `NdisMPauseComplete` avant le retour de
`KvpPause`. La documentation Microsoft décrit une complétion d'une pause ayant
retourné PENDING sans préciser explicitement ce scénario. Une barrière écrite
par `KvpPause` juste avant son retour ne prouve pas que le retour a eu lieu :
un autre processeur peut exécuter le worker avant l'instruction de retour.
Une correction concrète exige soit une garantie NDIS documentée autorisant la
complétion anticipée et une vérification que le chemin PENDING ne touche plus
l'adaptateur après publication, soit un drainage synchrone dont les dépendances
des callbacks NDIS sont démontrées sans cycle. Ne pas activer KVL1 sur la seule
base d'un délai, d'une mise en file ou d'un flush global de DPC.
