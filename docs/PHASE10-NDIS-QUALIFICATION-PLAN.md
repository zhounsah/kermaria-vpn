# Plan de qualification NDIS après build DATA_TRIAL

## Source courante `fc97886` — compilation finale différée

La [réconciliation KVB2/KBR0 et les réservations logiques KPR1/KPC1](../lab/evidence/phase10-realdata-trial/recovery-kvb2-20261103.md) doivent être compilées avec le reste du datapath stabilisé ; le build `b14808b` ne les couvre pas. Qualifier d'abord l'ownership du claim après crash SCM, CLEANUP et Halt, puis la présence durable et annulable des deux pompes, l'ACK KVL0 atomique, les consommateurs TX_PULL/RX_PUSH et la capture TX NDIS. Conserver les gates fermés en cas d'incertitude. Une campagne EWDK exacte Debug/Release, INF/CAT et gate viendra après ces raccordements, puis seulement une demande regroupée de signature/pose/charge avec checkpoints actuels et voie compatible Secure Boot B. Aucun résultat Windows réel n'est déclaré à ce jalon.

## Dernier build validé du 3 novembre — source exacte `b14808b`

Le [build DATA_TRIAL exact](../lab/evidence/phase10-realdata-trial/wdk-p10-final-ndis-b14808b-01/README.md), le [paquet non signé](../lab/evidence/phase10-realdata-trial/package-p10-final-package-b14808b-01/README.md) et le gate passent. L'[audit Pause Astra](AUDIT_NDIS_PAUSE_2026-11-03.md) retient provisoirement la sentinelle asynchrone : qualifier sur Windows l'unicité, le drainage, la durée de vie et l'acceptation NDIS, sans exiger un ordre de retour physique non établi. Le commit interne du propriétaire, KVR1 actif et le handler ACK sont préparés, mais `recovery_ready=0` sans producteur, KVC1 n'annonce pas KVL0 et les données restent fermées. Il faut un protocole noyau de réconciliation/drainage entre l'ancien et le nouveau FILE_OBJECT, puis l'attestation réelle du service et les gates TX/RX cohérents. Ensuite seulement : package fonctionnel signé par une voie compatible avec Secure Boot B, checkpoints actuels, autorisation distincte de pose/charge, Driver Verifier et recette A/B. Aucun de ces résultats runtime n'est revendiqué par la compilation.

## Gate précédent du 3 novembre — build exact `620e8b0`

La [source pilote exacte](../lab/evidence/phase10-realdata-trial/wdk-p10-final-ndis-620e8b0-01/README.md) et son [paquet non signé](../lab/evidence/phase10-realdata-trial/package-p10-final-package-620e8b0-01/README.md) passent EWDK DATA_TRIAL Debug/Release, gate, InfVerif et Inf2Cat ; tous les codes sont 0. Les producteurs TX, TX_PULL, RX_PUSH et worker RX ont des effets typés raccordés, mais les gates restent fermés. KVL1/ACK, Admit, TX/RX et Connected n'ont pas de preuve Windows. La [sonde Pause](../lab/evidence/phase10-realdata-trial/ndis-integration-03.md) montre un ordre direct du dernier TX où `PauseComplete` précède le retour physique `PENDING` sous ordonnanceur double ; la conformité Windows reste à établir. La [reprise SCM](../lab/evidence/phase10-realdata-trial/service-integration-03.md) exige une primitive noyau de récupération et de drainage attesté. Les checkpoints de A/B sont encore antérieurs au réseau actuel, d'après la [revérification en lecture seule](../lab/evidence/phase10-realdata-trial/private-inventory-20261103.md). B garde Secure Boot actif, sans accès Hardware Developer Center selon l'administrateur. Aucun test de chargement ou d'installation n'est autorisé ni techniquement prêt sur ce paquet.

## Gate précédent du 3 novembre — build exact `dc0de1e`

La [source compilée](../lab/evidence/phase10-realdata-trial/wdk-p10-final-ndis-dc0de1e-01/README.md) et le [paquet non signé](../lab/evidence/phase10-realdata-trial/package-p10-final-package-dc0de1e-01/README.md) passent leurs gates Debug/Release, InfVerif et Inf2Cat. Seul le renouvellement conjoint du propriétaire préparé a été ajouté depuis `79c9df3`. Pour une recette Windows, restent à réaliser l'ACK KVL1 atomique, les références de tous les effets TX/RX, le drainage et l'ordonnancement PauseComplete/PENDING, la qualification de chargement sous Secure Boot et les checkpoints actuels. Garder Connected et les données fermés jusqu'à ces preuves ; ne pas installer le paquet fail-closed.

## Gate précédent du 3 novembre — build exact `79c9df3`

La [source DATA_TRIAL compilée](../lab/evidence/phase10-realdata-trial/wdk-p10-final-ndis-79c9df3-01/README.md) a passé Debug/Release, gate et selftest ; son [paquet](../lab/evidence/phase10-realdata-trial/package-p10-final-package-79c9df3-01/README.md) a passé InfVerif/Inf2Cat, sans signature. Le tuple de lien reste préparatoire. Avant toute ouverture, implémenter un commit KVL1/ACK versionné et atomique, renouveler bail et propriétaire avec la même échéance, raccorder tous les producteurs aux références typées, puis qualifier PauseComplete/PENDING et le drainage sous NDIS Windows. Sans ces preuves, TX/RX et Connected restent fermés. La VM B Secure Boot On sans HDC et les checkpoints A/B anciens empêchent la recette d'installation dans l'état présent.


## Jalon du 3 novembre — source courante compilée, runtime non qualifié

La révision pilote `e2a8b1c` a passé [EWDK Debug/Release](../lab/evidence/phase10-realdata-trial/wdk-p10-final-ndis-e2a8b1c-01/README.md), le gate DATA_TRIAL et le [prévol INF/CAT](../lab/evidence/phase10-realdata-trial/package-p10-final-package-e2a8b1c-01/README.md), codes 0. Elle ferme une course CLEANUP mais conserve KVL1, TX/RX et Connected fermés. Le [contrat cible ACK/réservation](../windows/driver/KVL1-ACK-RESERVATION-LAB.md) détaille les trois preuves manquantes : propriétaire commun lié à la session et aux effets, renouvellement transactionnel avec le bail, ordre sûr PauseComplete/PENDING. Aucun build ou test simulé ne remplace la qualification NDIS Windows. Les snapshots A/B existants sont antérieurs à l'état actuel ; aucun nouveau checkpoint n'a été créé. B a Secure Boot actif, sans voie HDC disponible ; aucun pilote n'a été signé, installé ou chargé.

## État au 3 novembre 2026 et prochaine barrière

Le [build WDK exact `8fab717`](../lab/evidence/phase10-realdata-trial/wdk-p10-final-ndis-8fab717-01/README.md) et son [paquet non signé](../lab/evidence/phase10-realdata-trial/package-p10-final-package-8fab717-01/README.md) ont réussi les contrôles de compilation, d'INF et de catalogue. Ils ne qualifient pas le runtime NDIS. Le gate DATA_TRIAL retourne 0 pour cette source ; les variantes standard/candidat sont périmées. Le pilote refuse toujours KVL1 et les IOCTL de données ; aucun ACK lié atomiquement à la session KVP3, à l'epoch, au bail et aux pompes TX/RX n'a été prouvé. Résoudre ce contrat et le drainage Pause/Halt avant de considérer l'installation. Puis figer un nouveau commit pilote et reconstruire son paquet exact si la source change.

La VM B a Secure Boot actif et l'administrateur n'a pas d'accès Microsoft Hardware Developer Center. Les règles du laboratoire excluent la désactivation des protections ; la recette réelle A/B dépend donc d'une voie de signature compatible et d'une autorisation distincte, après qualification du code et checkpoints actuels. Les deux miniports, ARP, ICMP et la résilience restent à tester. Les jalons précédents ci-dessous sont historiques.


## Jalon de compilation et limite d'admission du 2 novembre 2026

Le [build DATA_TRIAL actuel](../lab/evidence/phase10-realdata-trial/wdk-p10-final-ndis-81d8a83-02/README.md)
qualifie la compilation de la source pilote `81d8a83` en Debug/Release x64,
avec codes 0, journaux/binlogs et SHA-256 invité/RDC-07. Le gate de preuves
retourne 0 pour la source `81d8a83` et signale séparément que les variantes
standard/candidat sont périmées. Le nouvel
[INF DATA_TRIAL](../lab/evidence/phase10-realdata-trial/trial-inf-preflight-20261102/README.md)
est un changement de source de paquet postérieur à ce build : le gate du HEAD
courant attend une nouvelle compilation. Les SYS non signés restent hors Git.

Cette compilation ne change pas le plan runtime : KVL1 refuse toujours,
aucun ACK noyau n'est défini, TX/RX et le lien restent fermés. Les tests de
durée de vie fournis par `81d8a83` sont sur doublures. Une qualification
Windows avec Driver Verifier, Pause/Restart/Halt et trafic réel exige d'abord
un contrat d'admission complet, un paquet installable, deux checkpoints
actuels et l'autorisation distincte de signature/installation/chargement.
La VM B a Secure Boot actif ; la [politique Microsoft de signature noyau](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/kernel-mode-code-signing-policy--windows-vista-and-later-)
doit être respectée sans désactiver une protection. Aucun chemin de signature
compatible n'a été démontré pour ce SYS non signé.

L'administrateur a confirmé ne disposer d'**aucun accès Microsoft Hardware
Developer Center** pour cette campagne. Microsoft précise que `TESTSIGNING`
nécessite la désactivation de Secure Boot et que la signature préproduction
avec Secure Boot actif passe par le Hardware Developer Center
([chargement test signé](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/the-testsigning-boot-configuration-option),
[préproduction et Secure Boot](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/preproduction-driver-signing-and-install)).
La consigne du laboratoire interdit de désactiver les protections Windows.
Avec la VM B actuelle, la voie d'installation du DATA_TRIAL n'est donc pas
établie. Ne pas demander la signature ou la pose de ce build fail-closed comme
s'il pouvait déjà produire un tunnel.

## Jalon du 2 novembre 2026

Le transport synthétique inter-VM est maintenant prouvé : A et B ont reçu respectivement 118 et 117 trames attendues par le serveur Rust Windows, sans chemin IP direct entre leurs réseaux de contrôle. [Preuves](../lab/evidence/phase10-realdata-trial/intervm-quic-20261102-a1/README.md). Cette recette ne livre aucun paquet NDIS Windows. Les fichiers temporaires, certificats, sockets et règles ont été retirés ; une nouvelle campagne mTLS/Ed25519 sera requise pour le futur essai pilote.

La [revue NDIS indépendante](../lab/evidence/phase10-realdata-trial/ndis-review-02.md) a reproduit sous doublures un TX rejeté tardivement après `PauseComplete`, puis complété une seule fois, sans établir de défaut Windows ni de use-after-free. Elle recommande une trace conjointe du callback TX, de `SendComplete`, de `PauseComplete` et de Halt sous NDIS réel. Aucun correctif pilote n'a été apporté sur cette seule hypothèse. Le build EWDK DATA_TRIAL validé reste celui de `24a9b7e` ; il ne couvre pas les sources courantes. KVL1/Admit et les IOCTL de données restent fermés.

## État pilote intégré après `3439b0f`

Une indication RX DATA_TRIAL tient désormais une référence d'effet du propriétaire du lien. Le timer et la notification de drainage Pause attendent son retour, et une révocation ne laisse pas réadmettre de nouvelle opération. Cette protection a été vérifiée sur doublures C ; l'admission demeure refusée, et aucune trame NDIS réelle n'a été indiquée. L'incertitude de l'ordre `MiniportPause`/`NdisMPauseComplete` subsiste. La prochaine qualification doit couvrir la course du retour `PENDING` et la durée de vie de l'adaptateur sous NDIS réel, avant tout déverrouillage de KVL1 ou du datapath. Le dernier build EWDK DATA_TRIAL validé reste celui des sources `24a9b7e` ; toute révision pilote ultérieure nécessite une compilation exacte avant signature ou installation, puis autorisation distincte pour ces dernières opérations.

Une conversion directe de `KvpPause` en attente **synchrone** du compteur de travaux n'est pas justifiée : `KvpSend` conserve une référence jusqu'au retour de `NdisMSendNetBufferListsComplete`, et le banc existant `adversarial_candidate_tx_test.c` fait entrer `KvpPause` depuis cette complétion. Attendre la référence dans cette pile créerait une dépendance circulaire dans ce scénario de réentrance. `adversarial_candidate_tx_test.py` a été relancé sur le checkout intégré avec code 0 et la réentrée simulée ; il ne démontre pas que NDIS réel adopte le même ordre. L'actuel `PENDING` évite cette attente, mais son ordre de complétion précoce doit être qualifié sous NDIS avant admission ; un simple délai de worker ne constitue pas une barrière de retour.

## Avancement ciblé du 2 novembre 2026

`e8750ba` invalide le propriétaire du lien lorsque la session courante est dépubliée. Le [test intégré](../lab/evidence/phase10-realdata-trial/link-revoke-integration-2026-11-02.md) passe sous WSL avec ASan/UBSan et NDIS simulé ; il ne qualifie pas l'ordre d'indication réel. Le prochain gate reste l'atomicité admission/révocation par session, epoch et bail, puis le drainage TX/RX et des indications à Pause/Halt. L'IOCTL KVE1 (`bc56a6d`) ne donne qu'un instantané, et KVL1 continue à refuser l'admission. Aucun DATA_TRIAL de ces sources n'est compilé ni installable.

## Gate actuel après intégration du 2 novembre 2026

`43ae5b3` rend cohérente la lecture de l'instantané KVL1 sous les verrous liaison/registre/session/bail ; le test intégré confirme encore le refus des données. Ce contrôle ne sérialise pas un futur effet `Connected` avec révocation, Pause ou Halt. Il ne change pas le gate WDK et n'autorise aucun chargement.

La preuve `wdk-24a9b7e-04` qualifie **uniquement la compilation de la source `24a9b7e`**. La source actuelle contient le refus fail-closed DATA_TRIAL de `836686a` et n'a pas de nouveau build WDK. `Test-DataTrialBuildEvidence.ps1` indique `STALE_FOR_CURRENT_SOURCES` pour standard/candidat et `MISSING_FOR_CURRENT_SOURCES` pour DATA_TRIAL ; le selftest du gate passe. Aucun des SYS historiques ne doit être signé ou installé comme version finale. Ne relancer l'EWDK qu'après stabilisation du contrat pilote, une seule fois pour la révision exacte à qualifier.

Avant cette compilation, livrer l'IOCTL d'attestation de disponibilité lié au service SID, à la session QUIC KVP3, au bail et aux pompes TX/RX de la même génération ; la minuterie doit invalider l'admission à trafic nul dès l'expiration. Le propriétaire de lien de `7d631ff` est instancié au démarrage DATA_TRIAL, arrêté à Pause, repris à Restart, retiré lors d'un retrait surprise et drainé à Halt. Le commit `5e37f91` ajoute une référence de travail et une complétion de Pause différée pour attendre les indications de lien ; les tests utilisent des doubles, sans qualification NDIS Windows. **Aucun chemin n'admet encore le lien** et `KvpLinkOwnerTrialAdmit` refuse inconditionnellement (`9254f21`). KVL1 a un parseur de 72 octets et un IOCTL qui vérifie SID, handle, bail, instance et epoch mais renvoie toujours `STATUS_ACCESS_DENIED` (`a6b24de`, `ca510ca`) ; l'assertion QUIC/pompes reste invérifiée. Avant de lever ces refus, démontrer l'ordre de `Disconnected` avec révocation, Pause et Halt, ainsi que le drainage de toutes les références sous NDIS réel. Voir [le contrat de fermeture](../windows/driver/DATA-TRIAL-READINESS-LAB.md) et [le contrat service proposé](../windows/client/Kermaria.Agent/PHASE10-CONTRAT-DISPONIBILITE.md). Les [règles Microsoft de Pause](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nc-ndis-miniport_pause) imposent le drainage TX/RX ; l'[annulation d'une minuterie NDIS périodique à PASSIVE_LEVEL](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nf-ndis-ndiscanceltimerobject) attend les DPC, mais ne remplace pas le rundown des autres appelants.

Les cibles de recette observées sont A `d581af1b-7270-4374-a5db-fe4f71283374`, B `6ccfd791-95fb-407e-8836-0f16d4f20d7e` et serveur `c31f4734-7a60-4851-8925-a4c70175a0e1`, uniquement sur deux vSwitch `Private` ([contrôle](../lab/evidence/phase10-realdata-trial/control-plane-2026-11-02.md)). A exécute encore l'ancien candidat `0.0.1.3`, B n'a pas de miniport. Les checkpoints existants précèdent la configuration actuelle ; **créer et relever deux checkpoints actuels** de A et B après contrôle de capacité, avant toute pose de la version finale. Le retour arrière devra cibler les InstanceId, InterfaceGuid et PublishedName relevés lors de l'installation, vérifier l'ancien SYS de A (`56B313190F9561253DC60EEB8C53F3B73A11E0B2757147E23D5A7CAAA42ED49F`) et contrôler les interfaces de réseau privé après retrait. [Inventaire](../lab/evidence/phase10-realdata-trial/driver-baseline-2026-11-02.md).

La signature de test, l'installation et le chargement restent soumis à une **autorisation distincte** sur paquet et checkpoints exacts. Si un mécanisme de transfert ou une protection Windows refuse une étape, ne pas changer de voie pour la contourner. Aucun `Connected`, ARP ou ping VPN n'est validé à ce stade.

La compilation `24a9b7e` est prouvée par `lab/evidence/phase10-realdata-trial/wdk-24a9b7e-04/`. Elle n'autorise aucune installation. Avant une recette sous Windows, figer le hash exact du SYS choisi, qualifier sa signature de test et préparer le retour arrière vers le checkpoint de la seule VM cliente de laboratoire concernée. Une autorisation distincte est requise pour signer, installer ou charger.

1. **Ownership TX/RX** : confronter les modèles existants aux chemins réels `MiniportSendNetBufferLists`, TX_PULL, RX_PUSH et worker RX. Vérifier que les NBL TX sont complétés une seule fois et que la copie en file n'est pas comptée comme livraison QUIC ; que les NBL RX sous `NDIS_RECEIVE_FLAGS_RESOURCES` restent valides jusqu'au retour d'indication ; que filtres OID, taille 60..1514, MAC et refus 802.1Q/802.1ad sont respectés.
2. **Pause/Restart/Halt** : relever les références actives, déclencher chaque transition sous Driver Verifier dans une VM jetable, observer l'unique complétion de Pause après drainage TX/RX, l'absence de deadlock CLEANUP/KVX1/Halt, et le refus des générations anciennes au Restart. Arrêter en cas de bugcheck ; conserver dumps et journaux avant tout rollback.
3. **Admission et révocation** : faire provenir l'autorisation de la session QUIC/TLS 1.3 et de la politique Ed25519 validées côté service/serveur, jamais d'un simple champ IOCTL. Vérifier invalidation sur révocation, perte de transport, Pause, retrait et arrêt service ; les effets data et les références NDIS doivent cesser avant libération.
4. **État du lien** : ne publier `Connected` que si admission distante authentifiée, bail noyau valide et pompes TX **et** RX opérationnelles dans la même génération. Le propriétaire temporisé appelle le helper d'indication, mais aucun producteur d'admission n'est raccordé ; cette intégration reste à développer et tester. Revenir à `Disconnected` sur toute perte de condition.
5. **Recette Windows A/B** : dans les seuls segments Hyper-V Private, capturer une trame Ethernet issue de la pile Windows via le miniport A, son transport QUIC et son indication via le miniport B. Ensuite vérifier ARP puis trois ICMP dans chaque sens sur les interfaces Kermaria, avec compteurs NDIS, journaux service/serveur et absence de chemin IP direct entre A et B. Les pings de contrôle Hyper-V restent une preuve séparée.

État au 2 novembre : ce plan est préparatoire. Aucune de ces étapes runtime DATA_TRIAL n'est validée par le build.
