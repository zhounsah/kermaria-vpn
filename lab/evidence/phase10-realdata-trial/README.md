# Phase 10 - resolver DATA_TRIAL, 1er novembre 2026

- Branche `lab/p10-realdata-trial-01` : premier commit fonctionnel de trial `9d45ebf`; renforcement phase ACTIVE et tests `e19633a`. Build WDK DATA_TRIAL de 9d45ebf seulement (le code de controle de phase/session a change dans e196).
- La variante standard et le candidat habituel gardent la resolution TX/RX en refus permanent. Une troisieme variante necessite des options WDK explicites et des dossiers de sortie independants.
- Le resolver trial verifie la publication de l instance, son identity/MAC, la session ACTIVE non drainante et le claim, les generations/epochs, la pause/restart et les ressources NDIS. Il suppose qu un rundown PnP est deja acquis par son appelant.
- Tests Linux/GCC ASan/UBSan : trial_adapter_resolver_test.sh, ownership_tx_resolver_test.sh, ownership_candidate_build_guard_test.sh, adversarial_candidate_publish_stop_test.sh, adversarial_candidate_registry_test.sh, security_candidate_data_test.sh et ownership_pause_candidate_test.sh : code 0. Nouveau test trial_build_flags_guard_test.sh : code 0 (trial sans couple de marqueurs refuse).
- Banc RX Python et banc RX complet C avec doublures, non suivi dans main : code 0. Aucun de ces tests ne remplace une verification du noyau Windows.
- Les quatre builds habituels Debug/Release (standard et candidat) et InfVerif ont code 0 pour ce commit, preuves de la VM WDK dans `wdk-existing-modes.json`.
- **DATA_TRIAL compile pour les sources 9d45ebf** : le lanceur batch a ete corrige puis execute dans la VM EWDK ; Debug x64 = 0 et Release x64 = 0, zero avertissement et zero erreur. Preuves : `wdk-9d45ebf-01/`. La correction ulterieure de phase ACTIVE / drain introduite dans e19633a n est pas couverte par ce build : recompiler le HEAD actualise avant paquet ou installation.
- Nouveau commit gel├® `22e63b0` : les quatre variantes standard/candidat et InfVerif valident encore code 0 ; la variante DATA_TRIAL du dernier code n est pas recompil├®e, car la pr├®paration du lanceur a ├®t├® refus├®e par les contr├┤les d execution (preuve `wdk-22e63b0-existing-modes.json`).
- Aucun SYS trial signe, installe ou charge ; le candidat Windows 0.0.1.3 valide precedemment reste intact.
- L activation de la resolution ne prouve pas le lien Up, ni l envoi par la pile Windows, ni la surete de Pause/Halt en presence de callbacks reentrants.
- Gate avant installation trial : WDK du HEAD exact (avec phase ACTIVE), qualification du cycle de vie et du worker, paquet signe, checkpoint cible et restauration precise.
- Un tunnel Ethernet Windows A/B n existe toujours pas.
- Nouveau commit 3dd120d : 4 builds EWDK standard/candidat Debug/Release reussis sans avertissement ni erreur ; InfVerif valide, preuves dans ../phase10c-wdk/p10-rxaccess-3dd120d-01/. DATA_TRIAL de ce commit toujours non compile, sans signature ni installation.
- Source 84a45f4 : compteur TX remise au service et non livraison distante ; WDK standard/candidat valide, traces ../phase10c-wdk/p10-txstats-84a45f4-01/ ; DATA_TRIAL encore non compile.
