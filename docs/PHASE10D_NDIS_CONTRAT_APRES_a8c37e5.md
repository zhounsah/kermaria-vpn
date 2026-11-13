# Contrat NDIS et contrôle DATA_TRIAL après a8c37e5

Périmètre : lecture des sources à `a8c37e5`, bancs à stubs ; aucun accès à la VM. Ce document ne prouve ni l'IPC SCM, ni une trame Windows, ni le transport QUIC.

## KVB1 et KVB2

La sonde `LabKernelControlProbe.Run` ouvre le périphérique, contrôle les capacités et l'identité KVI2/KVO2, puis appelle `BindIdentity`, qui envoie KVB1. Elle vérifie l'exclusivité et les refus TX/RX sans admission. C'est une sonde négative : KVB1 réclame l'instance et crée la session associée au fichier, mais ne fixe pas `recovery_ready`. Elle ne démontre pas une session de données.

La voie active LAB_ONLY utilise `KernelRecoveryFenceTrialLab` et `RecoverBindIdentity` : KVB2 demande le même LUID et la même génération, obtient le claim exclusif, vérifie le drainage de la révocation antérieure, puis renvoie KBR0 avec LUID, génération, identifiant et MAC ; le client compare ces champs à l'identité attendue. Une réponse KBR0 valide établit la barrière de récupération pour ce fichier, pas une attestation QUIC ou de présence permanente. Si KVB2 échoue après acquisition partielle, le handle doit être fermé pour libérer les ressources ; aucun succès ne doit être déduit d'un claim seul.

## Admission et données

`KvpControlReadinessTrial` sérialise KVL1 et les transitions terminales par `admission_lock`. Il exige session publiée, récupération, deux réservations KPR1 et deux échantillons KPH1 récents, avec LUID, génération, epoch et nonce identiques, ressources TX/RX et propriétaire RX vivant. La correspondance du bail et du propriétaire est vérifiée de nouveau avant commit. KVL0 n'est encodé qu'après commit réussi et porte un numéro d'admission non nul. Le noyau fait confiance au SID du service pour l'attestation de session ; il ne vérifie pas lui-même TLS ni la politique signée. Deux présences synchrones prouvent des échantillons récents, pas des IRP pendantes ni une livraison QUIC.

`KvpControlDataArmedTrial` est un instantané qui exige notamment récupération, numéro d'admission et deux présences valides. TX_PULL et RX_PUSH passent ensuite par `KvpControlDataPreflight` : bail, identité, contexte et acquisition d'un effet typé lié au propriétaire courant. Le worker RX réexamine cet effet avant l'indication. La prise d'effet et son drainage sont essentiels : une photographie de l'état seul ne suffit pas face à Pause, expiration, KPC1 ou CLEANUP. Les commentaires historiques dans `KvpControlDataPreflight` parlant d'un `FALSE` fixe ne décrivent pas le dispatch actuel, qui passe `KvpControlDataArmedTrial(file)` ; ne pas utiliser ce commentaire comme preuve d'une porte toujours fermée.

La réception utilise `NDIS_RECEIVE_FLAGS_RESOURCES` et récupère la copie après le retour de l'indication. Cela décrit le code ; la durée de vie et la sérialisation avec Pause/Halt/CLEANUP restent à qualifier avec NDIS réel. L'analyse statique et les stubs ne prouvent pas tous les entrelacements, en particulier l'ordre physique de retour/completion de Pause ni l'absence de deadlock de teardown. Aucun Connected artificiel ne constitue une preuve.

## Hypothèses falsifiables et limites

- KVB1 avec bail actif ne doit pas permettre KPR1, KVL0 ni transfert TX/RX, même avec une doublure de propriétaire permissive : nouveau cas dans `security_candidate_data_test.c`. La double présence ne peut pas être établie par cette voie, car KPR1 est déjà refusé.
- KVB2 et une seule présence ne doivent produire aucun ACK même avec commit permissif. Epoch et nonce périmés doivent aussi refuser le commit malgré deux présences fraîches.
- Les bancs existants `security_owner_pause_epoch_test.sh` et `security_control_rundown_close_test.sh` ciblent respectivement ancien worker et fermeture/drainage, avec stubs.
- Le commit de propriétaire est une doublure dans le banc de dispatch ; son test positif ne prouve pas la composition NDIS. Pendant le lot B, WSL ne répondait pas, y compris à `/bin/true`. La revue orchestrateur a ensuite corrigé la garde DATA_TRIAL du banc et l'attente erronée de KPR1 : les variantes candidat et DATA_TRIAL passent sous WSL avec ASan/UBSan. Ces résultats restent simulés.

Aucun défaut exécutable n'est démontré par ces nouveaux cas. Si un reproducer établit un défaut, corriger la source séparément, figer le commit, reconstruire DATA_TRIAL Debug/Release x64 avec WDK, contrôler INF/CAT et empreintes, puis qualifier le paquet et son retour arrière avant tout remplacement autorisé du pilote. La preuve Windows reste conditionnée à une procédure approuvée pour l'autotest SCM refusé, puis à la corrélation de trames et d'indications NDIS réelles.
