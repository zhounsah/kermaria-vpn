# Révocation de session et propriétaire de lien DATA_TRIAL

Le commit `3cc2e92` du worktree NDIS a été repris sous `e8750ba` dans `lab/p10-realdata-trial-01`. Le 2 novembre 2026, `wsl --cd /mnt/c/Users/zhounsah/AppData/Local/KermariaVPN/BuildRuns/p10-realdata-trial-01/source sh windows/driver/tests/trial_link_revoke_gap_test.sh` a retourné 0 avec ASan/UBSan : `LAB_ONLY: revoke session invalide lien injecte avant depublier; indication timer simulee`.

Le banc utilise les vrais modules C de session et de propriétaire, avec des fonctions NDIS remplacées et un état `active` **injecté par le test**. Il vérifie que la dépublication de la session courante invalide ce propriétaire, que le callback simulé indique ensuite `Disconnected`, et qu'une révocation tardive de l'ancienne session ne désactive pas la nouvelle. Le code réel garde `KvpLinkOwnerTrialAdmit` fermé ; aucune indication `Connected` ni aucun paquet Windows n'est prouvé.

L'invalidation est non bloquante : le test ne prouve ni accusé KVX1 après `Disconnected`, ni drainage TX/RX, ni absence de course NDIS réelle lors de Pause/Halt. La complétion différée de Pause reste à confronter à l'ordre réel de retour `NDIS_STATUS_PENDING` sur Windows. La source actuelle ne correspond pas au dernier build EWDK DATA_TRIAL `24a9b7e`.
