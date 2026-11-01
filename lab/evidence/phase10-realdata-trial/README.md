# Phase 10 - resolver DATA_TRIAL, 1er novembre 2026

- Commit source : `9d45ebf00ab729c7df0ef0bef0711a839903b650`, branche `lab/p10-realdata-trial-01`.
- La variante standard et le candidat habituel gardent la resolution TX/RX en refus permanent. Une troisieme variante necessite des options WDK explicites et des dossiers de sortie independants.
- Le resolver trial verifie la publication de l instance, son identity/MAC, la session ACTIVE non drainante et le claim, les generations/epochs, la pause/restart et les ressources NDIS. Il suppose qu un rundown PnP est deja acquis par son appelant.
- Tests Linux/GCC ASan/UBSan : trial_adapter_resolver_test.sh, ownership_tx_resolver_test.sh, ownership_candidate_build_guard_test.sh, adversarial_candidate_publish_stop_test.sh, adversarial_candidate_registry_test.sh, security_candidate_data_test.sh et ownership_pause_candidate_test.sh : code 0. Nouveau test trial_build_flags_guard_test.sh : code 0 (trial sans couple de marqueurs refuse).
- Banc RX Python et banc RX complet C avec doublures, non suivi dans main : code 0. Aucun de ces tests ne remplace une verification du noyau Windows.
- Les quatre builds habituels Debug/Release (standard et candidat) et InfVerif ont code 0 pour ce commit, preuves de la VM WDK dans `wdk-existing-modes.json`.
- **La troisieme variante DATA_TRIAL n est pas compilee** : premier lanceur batch mal forme, tentative de correction/execution bloquee par le controle de securite. Aucun contournement du refus.
- Aucun SYS trial signe, installe ou charge ; le candidat Windows 0.0.1.3 valide precedemment reste intact.
- L activation de la resolution ne prouve pas le lien Up, ni l envoi par la pile Windows, ni la surete de Pause/Halt en presence de callbacks reentrants.
- Gate avant installation trial : build WDK reel, qualification du cycle de vie et du worker, paquet signe, checkpoint cible et restauration precise.
- Un tunnel Ethernet Windows A/B n existe toujours pas.
