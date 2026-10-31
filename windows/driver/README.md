# Pilote Windows — LAB_ONLY

Le squelette NDIS refuse volontairement toute initialisation de carte et n'a jamais été compilé avec le WDK. Il ne contient aucun INF ni pilote installable. Le modèle de file mémoire sous `prototype/` est indépendant et ses tests s'exécutent en espace utilisateur avec `tests/test_queue.ps1`.

Lire [le rapport D01](../../docs/D01-PILOTE-LAB.md) avant toute suite : preuves disponibles, chaîne WDK à établir, étapes de conception et autorisation requise pour une installation en VM de laboratoire.

La préparation de construction et les limites multi-instance/signature figurent dans [D02 — Windows laboratoire](../../docs/D02-WINDOWS-LAB.md). Le script `build-lab.ps1` construit uniquement si une chaîne WDK/MSVC compatible est disponible ; il n'installe ni ne signe de pilote.

Les modèles séquentiels `prototype/adapter_model.*` et `prototype/ipc_frame.*` couvrent respectivement les files de deux instances et la validation d'un format d'échange exploratoire. Lancer `tests/test_models.ps1` avec un compilateur C11, en plus de `tests/test_queue.ps1`. Ils ne sont pas reliés à NDIS et ne prouvent ni sûreté en concurrence, ni fonctionnement Windows. Voir [contrat IPC exploratoire](IPC-LAB.md).
