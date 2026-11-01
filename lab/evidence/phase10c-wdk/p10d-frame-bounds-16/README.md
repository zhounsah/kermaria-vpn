# Build WDK des limites de trames — LAB_ONLY

Sources figées `f3945b9cba95d3b0605a2039c9634f6a072e0c60`, archive Git SHA-256 `9EFA8FC621C6935E7A353EBE132CAD8D71E5B5CAE2E273F16F88CCD9A864C321`. Dans la VM de construction déjà démarrée `KVP-WDK-BUILD-LAB`, SetupBuildEnv, SetupVSEnv, MSBuild Debug x64, MSBuild Release x64 et InfVerif `/w /v` ont retourné 0. Les deux builds indiquent zéro avertissement et zéro erreur ; InfVerif indique `INF is VALID`. Les journaux, binlogs et codes de sortie sont conservés ici.

Le SYS Release de 29 184 octets, conservé dans la VM, porte le SHA-256 `9C2B72F75855F040F284C245D981A30DAB522FEFBC3CDDB6B86A3977151E599A`. Cette révision borne le gate RX à la taille totale annoncée par l'OID et prépare un helper TX access sans tag ni offload, mais le chemin TX/RX reste déconnecté du miniport et les IOCTL de données restent refusés. Le build ne démontre ni Pause/Halt sûr, ni installation ou trafic Windows. Aucun pilote n'a été signé, installé ou chargé.
