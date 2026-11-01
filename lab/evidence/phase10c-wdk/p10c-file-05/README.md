# Compilation WDK du contexte fichier — LAB_ONLY

Sources figées `1021af11066111d568d2cd373fc348c2b18f5961`, archive SHA-256 `0734DE00270E5D79A287EBAEDFCF94E7E7FEB5805371C2E3337C98067CB216F4`. Dans la VM de construction déjà démarrée `KVP-WDK-BUILD-LAB`, SetupBuildEnv, SetupVSEnv, Debug x64, Release x64 et InfVerif `/w /v` retournent tous 0. Les deux journaux MSBuild affichent zéro avertissement et zéro erreur ; InfVerif indique `INF is VALID`.

Le projet compile le contexte non paginé par `FILE_OBJECT` candidat. Les journaux et binlogs sont conservés ; `summary.json` donne les empreintes des SYS/PDB dans l'invité. Le SYS Release vaut 14 848 octets, SHA-256 `E2FFCCA3F140B49C01C0D29EA80890BAE678AA5014CB38D39DD770A2191A7207`.

Le contrôle n'est pas enregistré par `DriverEntry`, et la liaison PnP n'est pas appelée depuis `CREATE`/IOCTL. Aucun CAT de cette révision, signature, installation, chargement, essai de jeton réel, PnP ou trame Windows n'est revendiqué. Les tests concurrents avec doublures ne remplacent pas la preuve d'extinction des callbacks en noyau.
