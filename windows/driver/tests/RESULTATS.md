# Preuve de test — modèle de file en espace utilisateur

Exécution du 31 octobre 2026, Windows x64, clang 23.1.4 llvm-mingw, options `-std=c11 -Wall -Wextra -Werror` :

```text
LAB_ONLY: tests de la file mémoire réussis
Code de sortie : 0
```

Commande : `./windows/driver/tests/test_queue.ps1 -Compiler <chemin-vers-clang.exe>`. Ce résultat concerne exclusivement `prototype/frame_queue.c` et `tests/frame_queue_test.c`. Il ne compile ni ne charge `ndis_skeleton.c`, ne crée aucune carte réseau et ne démontre aucun échange Ethernet.
# Complément phase 4 — 31 octobre 2026

`test_queue.ps1` et `test_models.ps1` ont réussi sous Windows avec Clang llvm-mingw local. `test_models.sh` a réussi sous WSL Ubuntu avec GCC 15.2, AddressSanitizer et UndefinedBehaviorSanitizer. Ces vérifications concernent du C utilisateur séquentiel ; aucun code noyau ou contrat NDIS n'est compilé ni exercé. Le script WDK échoue avant compilation parce que `cl.exe` et `msbuild.exe` sont absents du PATH. Aucune preuve de compatibilité, de signature ou d'installation Windows n'en résulte.

Le test supplémentaire `ndis_queue_test.c` compile la file expérimentale contre un faux `ndis.h` POSIX et échange 20 000 trames avec deux producteurs et deux consommateurs. Réussi sous WSL avec GCC 15.2 et ASan/UBSan ; `/tmp` étant saturé, lancement avec `TMPDIR=/var/tmp`. Ce test ne valide pas les verrous NDIS réels, les MDL, IRQL, le cycle PnP ou l'ABI du WDK.

Phase 5 : `test_models.sh` a réussi sous GCC 15.2 avec ASan/UBSan et faux NDIS pour les OID de configuration, deux états distincts et l'allocation/libération des ressources, avec injection des échecs des deux allocations. Ces résultats ne compilent pas `ndis_skeleton.c` ni ne vérifient l'ABI WDK ou les transitions NDIS ; la majorité des OID obligatoires et tout chemin RX restent absents.

L'admission TX en mode simulé couvre le refus quand le chemin est inactif, la liste contenant plusieurs buffers et la saturation ; le filtre RX couvre les destinations directe, broadcast et multicast par instance. Le script complet a réussi avec ASan/UBSan. Le callback TX n'est pas exercé, il reste inatteignable et ne transmet aucune trame ; aucun test NDIS réel n'est revendiqué.

La fonction RX indépendante est testée avec des substituts de MDL/NBL : erreurs d'allocation de MDL et NBL, longueur incorrecte, IRQL simulé et libération après indication. Elle n'est connectée à aucun datapath et aucune indication n'a été faite à Windows. Les substituts ne vérifient pas les contrats du noyau.
