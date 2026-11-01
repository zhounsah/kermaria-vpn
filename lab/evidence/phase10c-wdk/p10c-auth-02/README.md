# Essai WDK intermédiaire — LAB_ONLY

Sources `e8abb760654749e8cf0eb185b0655adca74f2e7e`. Debug et Release x64 échouent chacun (code 1) avec deux erreurs `C2371` dans `ntifs.h` : redéfinition de `PEPROCESS` et `PETHREAD` après inclusion de `ndis.h` dans la même unité C. InfVerif `/w /v` reste valide (code 0). Aucun SYS n'a été produit sur cet essai, aucun pilote chargé ou installé.

La correction suivante isole l'en-tête `ntifs.h` dans l'unité de sécurité et garde l'unité du contrôle sous `ndis.h`. Les journaux et binlogs de cet échec sont conservés pour distinguer le diagnostic de la prochaine compilation.
