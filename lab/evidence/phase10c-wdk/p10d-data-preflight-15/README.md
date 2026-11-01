# Build WDK de la prévalidation IPC TX/RX — LAB_ONLY

Sources figées `b854fa01de6889520231cc2a95d2ab346d6c4300`, archive Git SHA-256 `10410E2A0828668BF0205C26F1C58B8B7FF81095BBE549FFE91A0C57C3EE8D61`. Dans la VM de construction déjà démarrée `KVP-WDK-BUILD-LAB`, SetupBuildEnv, SetupVSEnv, MSBuild Debug x64, MSBuild Release x64 et InfVerif `/w /v` ont retourné 0. Les deux builds indiquent zéro avertissement et zéro erreur ; InfVerif indique `INF is VALID`. Les journaux, binlogs et codes de sortie sont conservés ici.

Le SYS Release de 29 184 octets reste dans la VM et porte le SHA-256 `39BC018F6EA4C3124AFA2BEBA2B66403619B2AFCFFBC61F9FE2689D31D4A6F36`. Le contrôle prévalide les requêtes TX/RX et les refuse encore systématiquement ; aucun transfert NDIS ou chemin de données réel n'est démontré. Aucun pilote n'a été signé, installé ou chargé pendant ce build.
