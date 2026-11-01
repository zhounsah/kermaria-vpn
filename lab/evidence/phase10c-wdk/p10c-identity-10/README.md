# Compilation WDK avec identité PnP opaque — LAB_ONLY

Sources figées `293f527781bf85190f70078e6414eed4f56f06a0`, archive Git SHA-256 `9B73A166CD74CBE906E2F1D278447D6A2A6142677787011E77BD760A684DE158`. Dans la VM de construction déjà démarrée `KVP-WDK-BUILD-LAB`, SetupBuildEnv, SetupVSEnv, MSBuild Debug x64, MSBuild Release x64 et InfVerif `/w /v` retournent tous 0. Les deux builds affichent zéro avertissement et zéro erreur ; InfVerif indique `INF is VALID`.

Le projet compile la lecture/création de `KermariaInstanceIdV1` dans la clé privée PnP, le refus des collisions locales ID/MAC et KVI2/KVO2. Les tests C avec doublures couvrent stockage malformé, concurrence, deux instances et refus de divergence entre l'identité KVK1 et celle du registre NDIS. `summary.json` et les journaux/binlogs conservent diagnostics et empreintes ; le SYS Release de 22 528 octets dans l'invité vaut SHA-256 `C76B515D0BD3EB28717D66877D6E63772D136236B87887862D045CB049B2B400`.

Aucun pilote n'a été installé ou chargé. La persistance réelle après PnP/reboot, les collisions entre clones sur deux hôtes, le contrôle du jeton et la durée de vie NDIS ne sont pas démontrés par cette compilation ni par les doublures.
