# Build WDK du dispatch de données fermé — LAB_ONLY

Sources figées `319954b54fd70ae06a057d4091260485eccbbe5b`, archive Git SHA-256 `04F9D4C89024CDD1884EF55FD610A3A3A1243D42701F9546A6DB4929BD897024`. Dans la VM de construction déjà démarrée `KVP-WDK-BUILD-LAB`, SetupBuildEnv, SetupVSEnv, MSBuild Debug x64, MSBuild Release x64 et InfVerif `/w /v` ont tous retourné 0. Les builds indiquent zéro avertissement et zéro erreur ; InfVerif indique `INF is VALID`. Journaux, binlogs, codes de sortie et empreintes sont conservés ici.

Le SYS Release de 32 256 octets, conservé dans la VM, porte le SHA-256 `C1918C463895C3E67BF46DF169EC9B551464C984A6F7FAFBD6CD7AB585BDC071`. Le dispatch TX/RX réserve désormais le bail et l'instance PnP pendant l'appel du pont, mais son résolveur de gate retourne toujours `NULL`. Même une requête valide reste donc refusée sans file ni indication NDIS. Le build ne prouve pas la sûreté de Pause/Halt, ni un transfert réel. Aucun pilote n'a été installé ou chargé.
