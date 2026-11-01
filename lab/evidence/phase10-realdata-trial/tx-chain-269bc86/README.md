# Phase 10 - durcissement du double parcours TX NET_BUFFER_LIST (LAB_ONLY)

## Defaut reproduit
- Source NDIS candidate : `windows/driver/ndis_queue_lab.c`. Avant correction, `KvpNdisQueuePushNbl` compte les NET_BUFFER lors du precontrole puis parcourt a nouveau la chaine pour les copier dans un lot de staging non pagine.
- Si la chaine est raccourcie entre les deux passages, le code pouvait publier des entrees de file non initialisees ; le nouveau test C red echouait par assertion avec code 134.
- Si la chaine etait allongee, l ancien parcours pouvait indexer au-dela du staging alloue. Une longueur de trame modifiee a la seconde lecture pouvait aussi contourner la borne de 1514 octets.
- Le contrat NDIS exige que le proprietaire garde la chaine valide ; ce nouveau test modelise des mutations non conformes pour verifier une defense en profondeur, pas un comportement NDIS normal.

## Correctif exact
- Commit source `269bc8636dedca8fcfe528ecfa489bcf1a1140f5`.
- Dans le second parcours, refus immediat si `copied >= count` AVANT indexation du staging.
- Revalidation de la longueur d une trame : minimum Ethernet 14, maximum 1514 octets sans FCS.
- Refus du lot si `copied != count` avant toute publication en file TX.
- Liberation du staging et decrementation de `queue->staging` sur tous ces chemins ; aucune trame partielle ne doit etre publiee.
- Parcours normal de deux trames encore accepte et depilable.

## Resultats relus
- `adversarial_tx_chain_mutation_test.sh` : code 0 sous WSL C11, `-fsanitize=address,undefined`. Le banc couvre chaine raccourcie, chaine allongee, longueur hors borne et lot valide.
- `test_models.sh` : 13 bancs C au lieu de 12, code 0. Le banc adversarial est integre dans cette suite standard.
- `adversarial_pause_staging_test.py` : code 0, simulation de la file pendant Pause.
- `ownership_candidate_purge_test.py` : code 0, purge du proprietaire, travail in-flight et retrait.
- `ndis_skeleton.c` SHA256 deja constate dans les tests : `d0063c81f99ecfe3f4c6d669546e4045945e2910db9b657b3a8786be53f0d253`.
- Logs : `mutation-asan-ubsan.log`, `all-models-asan-ubsan.log`, `pause-staging.log`, `owner-purge.log`.

## Limitations
- Les tests sont des modeles utilisateurs qui utilisent des stubs NDIS et GCC avec ASan/UBSan : aucune certification WDK/Driver Verifier, aucune execution noyau.
- Le dernier commit DRIVER modifie requiert une compilation WDK sur cette SOURCE EXACTE, en particulier `KvpLabDataCandidate=true` ET `KvpLabRealDataTrial=true` avant tout pilote actif. Cette campagne ne l a pas faite.
- Les protections de securite bloquent des etapes du DATA_TRIAL WDK/transfer de config ; aucune procedure alternative de contournement n a ete employee.
- Le binaire Rust 91b9dbb reste seulement sur RDC-07, aucun serveur QUIC entre les VM Windows, aucun ping via miniport Kermaria.
- Le reseau de controle prive A/B reste isole, aucune modification des services HOME.BZH ni des autres VM.
