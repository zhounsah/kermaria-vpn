# Preuve de test — modèle de file en espace utilisateur

Exécution du 31 octobre 2026, Windows x64, clang 23.1.4 llvm-mingw, options `-std=c11 -Wall -Wextra -Werror` :

```text
LAB_ONLY: tests de la file mémoire réussis
Code de sortie : 0
```

Commande : `./windows/driver/tests/test_queue.ps1 -Compiler <chemin-vers-clang.exe>`. Ce résultat concerne exclusivement `prototype/frame_queue.c` et `tests/frame_queue_test.c`. Il ne compile ni ne charge `ndis_skeleton.c`, ne crée aucune carte réseau et ne démontre aucun échange Ethernet.
