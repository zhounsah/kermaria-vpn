# DATA_TRIAL : exclusion pendant la révocation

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
