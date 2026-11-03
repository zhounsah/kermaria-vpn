# Lot B — état des essais, 3 novembre 2026

Base `a8c37e56e34f97c5a79ac37871fe1406151eb706`, branche `codex/p10d-after-a8c-b`, worktree isolé. Aucun accès VM et aucune exécution de l'autotest SCM refusé. Source exécutable du pilote et INF inchangés.

Ajouts dans `security_candidate_data_test.c` : refus KVL1 avec une seule présence et commit de propriétaire doublé permissif ; refus avec epoch/nonce périmés et deux présences ; refus KVB1 même avec bail, deux présences et commit doublé permissif, puis refus TX/RX. Les tests inspectent les codes, l'absence d'ACK/admission et l'absence d'effets de données. Ils sont des stubs, pas un test Windows.

Essais lancés sous WSL Ubuntu-26.04 : `security_trial_data_closed_test.sh`, `security_owner_pause_epoch_test.sh`, `security_control_rundown_close_test.sh`. Aucune sortie après plus de 40 secondes ; une commande indépendante `wsl.exe -d Ubuntu-26.04 -- /bin/true` ne rendait pas non plus. Les quatre commandes de cette session ont été interrompues par Ctrl+C (code hôte 1). Aucun résultat compilateur, ASan ou UBSan n'a été obtenu ; tests **NON EXÉCUTÉS / NON VALIDÉS**, et non échecs des assertions. Aucun redémarrage WSL ni autre service n'a été tenté.

Reproduire après rétablissement normal de WSL :

```sh
bash windows/driver/tests/security_trial_data_closed_test.sh
bash windows/driver/tests/security_owner_pause_epoch_test.sh
bash windows/driver/tests/security_control_rundown_close_test.sh
```

Le détail de l'audit et les critères Windows sont dans `docs/PHASE10D_NDIS_CONTRAT_APRES_a8c37e5.md`. Les preuves antérieures WDK du pilote `572a00b` demeurent historiques ; ce lot ne produit aucun nouveau build WDK et ne prouve aucun flux NDIS/QUIC.
