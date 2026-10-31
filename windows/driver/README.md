# Pilote Windows — LAB_ONLY

Le squelette NDIS refuse volontairement toute initialisation de carte et n'a jamais été compilé avec le WDK. Il ne contient aucun INF ni pilote installable. Le modèle de file mémoire sous `prototype/` est indépendant et ses tests s'exécutent en espace utilisateur avec `tests/test_queue.ps1`.

Lire [le rapport D01](../../docs/D01-PILOTE-LAB.md) avant toute suite : preuves disponibles, chaîne WDK à établir, étapes de conception et autorisation requise pour une installation en VM de laboratoire.
