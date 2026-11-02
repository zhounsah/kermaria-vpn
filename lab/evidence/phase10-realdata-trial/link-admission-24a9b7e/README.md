# Phase 10 : barri├¿re d admission du lien et invalidation NDIS (LAB_ONLY)

## Source et m├®canisme
- Model C introduit dans `bb1471ab772203542b5d24e1a2c63c29d918fb40` : `kvp_link_admission_lab.c/.h`.
- Int├®gration aux callbacks NDIS dans le commit `24a9b7edc05a940e98ee391de49fc18e88385564`.
- L initialisation cr├®e un verrou NDIS et un ├®tat Paused. La reprise `KvpRestart` ouvre une nouvelle g├®n├®ration sans admission implicite.
- `KvpPause`, `KvpHalt`, Surprise Remove, Shutdown normal et les erreurs d initialisation suppriment la preuve de disponibilit├® du lien ; Halt lib├¿re le verrou apr├¿s drainage.
- Les m├®thodes internes v├®rifient explicitement la g├®n├®ration, un fait QUIC valid├® par un appelant de confiance, une session locale et les deux consommateurs TX/RX.
- Une entr├®e perim├®e, une seule pompe, la r├®vocation, le changement d epoch ou un d├®bordement de g├®n├®ration ne peut pas r├®tablir Ready.
- Il n existe encore AUCUN appel de service attestant la disponibilit├® des deux consommateurs, et aucune transition NDIS_STATUS_LINK_STATE Connected n est publi├®e. Cette barri├¿re est une brique de s├╗ret├® non une connexion fonctionnelle.

## Bancs et port├®e
- `models-14-asan-ubsan.log` : 14 mod├¿les C/GCC ASan/UBSan r├®ussis, code 0.
- `link-admission-concurrency.log` : ├®poques obsol├¿tes, admissions partielles, 10000 invalidations concurrentes et d├®bordement ÔÇö code 0.
- `static-lifecycle-wiring.log` : v├®rifie l int├®gration au code WDK et l absence d indication Connected pr├®matur├®e ÔÇö code 0.
- `summary.json` contient les SHA-256 des trois logs.
- Cela ne prouve PAS l absence de course sous le vrai noyau Windows ; les tests stubs et statiques restent insuffisants pour Driver Verifier.

## Build Microsoft
- Quatre compilations WDK sur cette source exacte, chacune 0 warning/erreur ; InfVerif valide ; aucun driver install├®.
- Les 28 fichiers de preuve WDK (4 binlogs compris), compar├®s par SHA-256 avec la VM de build : `lab/evidence/phase10c-wdk/p10-linkwired-24a9b7e-01/README.md`.
- DATA_TRIAL r├®el non compil├® ni qualifi├®. L indication Connected n├®cessite encore les ├®v├®nements du service QUIC, la s├®rialisation avec Pause/Halt et une recette NDIS en VM avec rollback.
