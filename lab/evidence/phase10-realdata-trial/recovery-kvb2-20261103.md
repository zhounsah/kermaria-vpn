# Phase 10 — réconciliation KVB2 locale, 3 novembre 2026

Branche `lab/p10-realdata-trial-01`. Source noyau/service `61210d4`, correctif du banc de claim `973b72c`, fermeture de la course KVA1/KVB2 `9732d9b`. Aucun binaire WDK de cette source n'a été produit : la dernière campagne Debug/Release archivée reste celle de `b14808b` et ne couvre pas KVB2.

`KVB2` (IOCTL 0x80B, entrée 24 octets, sortie 48) tente le claim exclusif de l'instance sur le nouveau FILE_OBJECT. `KBR0` répond seulement après initialisation de session, contrôle du lien sans effet restant et identité PnP exacte. L'ancien propriétaire conserve son claim jusqu'au drainage ; la révocation du lien interdit aussi une nouvelle attribution prématurée. Un refus ne publie pas d'accusé partiel. CLEANUP pose un état terminal avant le drainage. Un KVA1 concurrent et réentrant est refusé tant que KVB2 est en cours. Le service possède le codec strict et `KernelRecoveryFenceTrialLab`, mais l'entrée SCM réelle utilise encore les deux fournisseurs indisponibles. `pumps_ready=0` sans producteur ; KVL1, TX/RX et Connected restent fermés.

Vérifications exécutées localement :

| Commande ciblée | Résultat | Portée |
|---|---|---|
| `security_trial_data_closed_test.sh` | code 0 ; ancien claim refusé, récupération du claim libéré, tailles KVB2 invalides, KVL1 refusé malgré KVB2, ancienne révocation refusée, CLEANUP et Pause/Restart | C avec NDIS et Windows simulés, ASan/UBSan |
| `security_candidate_data_test.sh` | code 0 | variante candidate, C simulé |
| `ownership_candidate_build_guard_test.sh` | code 0 | combinaisons de macros du candidat |
| `ownership_rx_retirement_test.sh` | code 0 | claim et worker RX simulés |
| `ownership_claim_transfer_test.sh` | échec initial de liaison sur stub manquant ; code 0 après `973b72c` | transfert de claim simulé |
| `dotnet run --project windows/client/Kermaria.Client.Tests/Kermaria.Client.Tests.csproj -c Release -- --phase10-service-recovery` | code 0 | ordre de récupération et refus de l'ancien owner avec doubles |
| `dotnet run --project windows/client/Kermaria.Client.Tests/Kermaria.Client.Tests.csproj -c Release -- --phase10-service-03` | échec initial après mauvais magic dans la doublure ; code 0 après correction | codecs service et scénario simulé, aucun pilote |

Les résultats ne prouvent ni redémarrage réel du SCM ni drainage sous NDIS Windows. L'exclusivité du claim et la durée de vie de l'ancien propriétaire doivent être vérifiées sous Driver Verifier après une voie de signature et un chargement explicitement autorisés. L'ACK KVL0, les deux pompes, la capture NBL Windows et le chemin de livraison distante restent à intégrer avant un build dit final. Secure Boot de CLIENT-B et l'absence de voie Hardware Dev Center sont des blocages séparés pour la future pose du pilote.

Le point de raccordement suivant est identifié : `PreparedFramePumpsLab.Worker` marque chaque tâche `Prepared` avant `release.Task`, puis n'appelle la pompe qu'après l'ACK. Ce signal prouve l'ordonnancement des tâches, pas la disponibilité du TX_PULL, du RX_PUSH ou du transport. Le câblage de `pumps_ready` doit donc reposer sur une réservation de ressources/pompes liée au claim et révocable immédiatement à la perte d'un worker ; recopier simplement `Prepared` dans un flag noyau ouvrirait le lien sur une preuve insuffisante.

### Revue ciblée avant l'arrêt de 09:00

Au HEAD `aa56d71`, `--phase10-ack-target` et `security_trial_data_closed_test.sh` ont chacun rendu 0. Le premier utilise des doubles pilote/QUIC et démontre la séparation entre tâches préparées et pompes démarrées ; le second confirme l'absence d'ACK KVL1, y compris après KVB2, ainsi que les refus CLEANUP et Pause/Restart. Aucun de ces tests ne démontre une réservation de pompe réelle. `KvpDataCandidateEffectAcquireTrial` exige déjà un propriétaire de lien préparé ; il ne peut donc pas servir de preuve *avant* KVL1 sans créer une dépendance circulaire. TX_PULL rend immédiatement une file vide, et le dispatch ne possède aucun IOCTL de présence de pompe annulable. La prochaine modification doit introduire une réservation préalable, liée au claim, au bail, à l'epoch et au FILE_OBJECT, dont l'annulation/fermeture révoque l'admission et dont les références se drainent avant CLEANUP/Halt. La transaction KVL1 devra la vérifier sous le même ordre de verrous que le commit du propriétaire. Aucun flag de disponibilité ni ACK positif n'a été ajouté sur la base de `Prepared`.

### Enregistrement logique pré-admission `fc97886`

Le pilote DATA_TRIAL accepte KPR1 (0x80C, direction TX ou RX, tuple LUID/génération/epoch/nonce) seulement sur le FILE_OBJECT authentifié, récupéré par KVB2, avec claim et bail actifs, session publiée et ressources résolues. Les deux directions partagent un même tuple ; KPC1 (0x80D) annule les réservations et interdit leur re-publication sur ce fichier. KVX1 et CLEANUP effacent également la réservation. KVL1 vérifie leur présence et leur identité, **mais `pumps_ready` reste zéro** : ces IOCTL synchrones ne gardent aucun IRP, aucune référence de ressource et ne prouvent pas la vie des workers ni QUIC. Ils ne transportent aucune trame. Le chemin standard/candidat garde les données fermées.

`security_trial_data_closed_test.sh` : code 0 avec deux réservations avant KVL1, refus d'ACK, nonce d'annulation invalide refusé, annulation terminale et refus de re-enregistrement. `security_candidate_data_test.sh` : code 0. Tests à doubles NDIS et ASan/UBSan, sans Windows réel. Pour une preuve durable de disponibilité, il reste à lier au service deux opérations de présence annulables ou une équivalence démontrée, puis à vérifier leur vie **atomiquement** avec le commit KVL1 ; un simple masque observé avant commit pourrait être annulé entre les deux. L'expiration/Pause rend le tuple logiquement périmé par la revalidation de bail/epoch, mais le masque mémoire peut rester jusqu'à KVX1/CLEANUP. Aucun nouveau build WDK de `fc97886`.
