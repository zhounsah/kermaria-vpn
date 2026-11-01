# Compilation WDK de la liaison poignée–instance — LAB_ONLY

Sources figées `312899e30f916f41466e0abd33361ba48aadaafb`, archive SHA-256 `0021796A4D6E952EF59FDAD21F1EC5E4B21FDF5D92EE2B73374E6FE2A3632948`. Dans la VM de construction `KVP-WDK-BUILD-LAB` déjà démarrée, SetupBuildEnv, SetupVSEnv, Debug x64, Release x64 et InfVerif `/w /v` retournent tous 0. Les deux journaux MSBuild affichent **zéro avertissement et zéro erreur** ; InfVerif indique `INF is VALID`.

Le projet WDK compile 17 unités C, dont le registre d'instances, la liaison de poignée expérimentale et le contrôle du thread émetteur de l'IRP. `summary.json` conserve les empreintes des SYS/PDB dans l'invité ; le SYS Release vaut 14 848 octets, SHA-256 `C6D88E4CEAAB2B4E0F771C597AF76D358307E0CD4017FCEE9D325DA5F41B56D5`. Les journaux et binlogs sont conservés ici.

La liaison de poignée n'est pas appelée par `CREATE`/IOCTL ; le contrôle n'est pas enregistré par `DriverEntry`. Aucun CAT de ce build, signature, installation, chargement, PnP ou trafic Windows n'est revendiqué. La compilation ne prouve pas les durées de vie réelles ni l'identité du jeton sous Windows.
