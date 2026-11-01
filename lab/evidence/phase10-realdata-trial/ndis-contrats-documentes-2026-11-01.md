# Phase 10 - relecture de contrats NDIS (source uniquement, LAB_ONLY)

## Comportements verifies dans les sources
- windows/driver/ndis_send_lab.c : KvpNdisRejectSendChain initialise les statuts NBL en NDIS_STATUS_PAUSED. La recommandation Microsoft sur les envois pendant Pausing est donc respectee sur ce point.
- windows/driver/ndis_rx_worker_lab.c : le callback libere son NDIS_IO_WORKITEM au debut. Microsoft autorise explicitement cette liberation depuis le callback, apres retrait de la file. Ce n est pas a lui seul une anomalie.
- windows/driver/ndis_receive_lab.c : NDIS_RECEIVE_FLAGS_RESOURCES est positionne ; le callback recupere et libere les NBL apres le retour de NdisMIndicateReceiveNetBufferLists, conforme a ce contrat.
- windows/driver/ndis_skeleton.c : Pause utilise un compteur sends_active incluant les admissions de travail, un sentinel et une completion NdisMPauseComplete lorsque le compteur retombe a zero.
- Ces constats sont une lecture de code, pas une demonstration d absence de races ni une validation runtime WDK de DATA_TRIAL.

## Microsoft Learn
- https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nc-ndis-miniport_pause
- https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nf-ndis-ndisqueueioworkitem
- https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nf-ndis-ndisallocateioworkitem
- https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nf-ndis-ndismindicatereceivenetbufferlists

## Analyse WDK en VM - tentative de preparation
- Source pilote du commit WDK valide : 84a45f4 ; dernier commit de branche au debut du controle 0424bec (seuls des fichiers client/docs ont change depuis).
- La VM KVP-WDK-BUILD-LAB possede toujours la copie source figee du commit 84a45f4 et le ruleset WDK DriverRecommendedRules.ruleset.
- Un repertoire de campagne LAB_ONLY analysis-candidate-84a45f4-01 a ete cree dans la VM. La demande de copie des sources a ete refusee par les controles de securite des outils. Un controle en lecture seule a confirme ce repertoire vide (0 entree, aucun projet ni rapport) ; ce repertoire vide a ensuite ete supprime sans toucher aux sources WDK.
- Aucun resultat /analyse WDK n a donc ete obtenu ; pas de relance via un chemin alternatif. Ne pas le confondre avec les quatre builds WDK standard/candidat deja valides.

## Suites necessaires avant pilote actif
- DATA_TRIAL exact toujours non compile (garde read-only retourne code 2).
- Qualifier Pause, Halt, CLEANUP et revocation sous un vrai noyau Windows avant de declarer Connected.
- La topologie Windows A/B complete et les captures ARP/ICMP ne sont pas presentes.
