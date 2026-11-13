# Audit NDIS nocturne — LAB_ONLY, 3 novembre 2026

Base exacte : `58ffeaf4e3124116ad6347cbc70cef4d80ddbcf2`, branche isolée `codex/overnight-ndis-20261103`. Aucun code exécutable du pilote modifié. Les fichiers et codes de sortie des exécutions sont dans ce répertoire, avec horodatages UTC dans `results.json`.

## Course examinée : indication RX en cours pendant Pause

Dans `ndis_rx_worker_lab.c`, le worker garde une référence de travail adaptateur et un ticket de worker pendant `KvpRxIndicateCopy` ; ensuite il libère l'effet, termine la référence adaptateur, rend le ticket worker puis appelle éventuellement `KvpAdapterCandidatePauseComplete`. Une indication `NDIS_RECEIVE_FLAGS_RESOURCES` ne rend sa NBL qu'au retour de l'appel NDIS. Un achèvement de Pause anticipé créerait un risque de libération de ressources encore utilisées.

Nouveau critère de test : suspendre sur un second thread le véritable callback `KvpRxWorkerCallbackLab` à l'intérieur de la **doublure** `KvpRxIndicateCopy`, simuler une demande de Pause et vérifier qu'aucune complétion supplémentaire n'a lieu, puis libérer l'indication et vérifier exactement une complétion et zéro référence de worker/adaptateur. Le banc compile le worker et les modules retirement/registry réels, mais remplace notamment les fonctions NDIS, l'acquisition adaptateur, la demande de Pause et l'indication ; il utilise le candidat normal, **pas DATA_TRIAL**. Il ne démontre donc ni le cycle NDIS réel ni la libération de l'effet spécifique DATA_TRIAL. Le retrait PnP simulé couvert par le même banc n'est pas un vrai `MiniportHalt`.

| Test | Code | Portée |
| --- | ---: | --- |
| `adversarial_rx_workitem_test.sh` | 0 | Nouveau scénario ci-dessus, ASan/UBSan ; doubles NDIS. |
| `trial_pause_link_test.py` | 0 | Fonctions extraites, DATA_TRIAL avec ordonnanceur fictif. |
| `trial_pause_late_send_review.py` | 0 | Fonctions extraites, DATA_TRIAL, ASan/UBSan ; arrêt tardif et poison terminal sous simulation. |

Les deux derniers journaux documentent des ordres simulés sensibles : `PauseComplete` avant le retour physique `PENDING`, et envoi rejeté encore en cours lors d'une complétion de Pause. Ils ne prouvent pas que Windows autorise ces ordres, ni une UAF Windows. Aucun correctif de synchronisation n'est établi à partir de ces seuls modèles. Les gates et les propriétés du contrat NDIS réel restent à qualifier.

## Build, état et décision

- Aucun build WDK de ce commit, ni compilation DATA_TRIAL nouvelle : `msbuild.exe` et `cl.exe` non trouvés dans le PATH et aucun répertoire WDK build local détecté. La VM WDK n'a pas été contactée ; les refus antérieurs n'ont pas été contournés. Le build historique `572a00b` demeure une preuve historique, pas un nouveau build de ce commit.
- Aucun pilote signé, installé ou chargé ; aucune opération VM, hyperviseur, réseau, protection, service ou production. Aucun IPC natif et aucun trafic Ethernet Windows réel testé.
- **NO-GO 10D/10E, Connected et pilote pour données réelles** : le cycle complet Pause/RX/Restart/Halt et les durées de vie DATA_TRIAL sous NDIS ne sont pas validés ; ouverture IPC sous SID SCM et chemin réel de bout en bout restent non prouvés.
- Prochain blocage technique : qualifier dans la VM de laboratoire autorisée les durées de vie et l'ordonnancement NDIS réels autour de Pause/Restart/Halt avec RX en vol, à partir d'un build WDK DATA_TRIAL exact et de gates/rollback vérifiés ; l'IPC natif précédemment refusé exige une voie explicitement autorisée, sans contournement.
