# Pilote Windows — LAB_ONLY

Le squelette NDIS refuse volontairement toute initialisation de carte et n'a jamais été compilé avec le WDK. Il ne contient aucun INF ni pilote installable. Le modèle de file mémoire sous `prototype/` est indépendant et ses tests s'exécutent en espace utilisateur avec `tests/test_queue.ps1`.

Lire [le rapport D01](../../docs/D01-PILOTE-LAB.md) avant toute suite : preuves disponibles, chaîne WDK à établir, étapes de conception et autorisation requise pour une installation en VM de laboratoire.

La préparation de construction et les limites multi-instance/signature figurent dans [D02 — Windows laboratoire](../../docs/D02-WINDOWS-LAB.md). Le script `build-lab.ps1` construit uniquement si une chaîne WDK/MSVC compatible est disponible ; il n'installe ni ne signe de pilote.

Les modèles séquentiels `prototype/adapter_model.*` et `prototype/ipc_frame.*` couvrent respectivement les files de deux instances et la validation d'un format d'échange exploratoire. Lancer `tests/test_models.ps1` avec un compilateur C11, en plus de `tests/test_queue.ps1`. Ils ne sont pas reliés à NDIS et ne prouvent ni sûreté en concurrence, ni fonctionnement Windows. Voir [contrat IPC exploratoire](IPC-LAB.md).

`ndis_queue_lab.*` prépare une file noyau bornée, verrouillée et allouée en mémoire non paginée, capable de copier un `NET_BUFFER` dans une case. Elle est incluse dans le projet WDK mais **n'est branchée à aucun callback**, ne constitue pas un chemin TX/RX et n'a pas été compilée avec le WDK. Les tests Linux utilisent un faux `ndis.h` et des mutex POSIX : ils testent seulement la logique de file en concurrence, pas l'ABI Windows, les MDL, IRQL, la durée de vie ou NDIS. La destruction impose l'arrêt préalable de tous les utilisateurs ; aucun protocole de référence ou de drainage n'est encore implémenté.

Phase 5 : le code prépare des ressources par instance et un sous-ensemble de requêtes OID `set` (filtre, lookahead, liste multicast) ; le callback OID les appelle mais reste inatteignable car `KvpInitialize` libère les ressources et retourne toujours un échec. Les listes, longueurs et états par instance sont testés contre le faux NDIS. Les autres OID obligatoires, les attributs Ethernet, la synchronisation PnP, l'identité MAC, les chemins TX/RX et le paquet restent à développer. Aucun succès d'adaptateur ou de pilote ne peut être déduit de ces tests.

Le callback TX complète chaque liste avec l'état `PAUSED` tant qu'aucun consommateur IPC n'existe. Une fonction expérimentale copie un seul `NET_BUFFER` par liste dans une file bornée quand son appelant lui passe un état prêt ; elle refuse les listes multiples et les files saturées. Cet état n'est jamais activé par le pilote et la durée de vie du contexte reste à concevoir. La classification de destination RX est testée séparément, sans allocation ni indication de `NET_BUFFER_LIST` vers Windows. Le [candidat INX](package/README.md) est non validé et hors projet de build.
