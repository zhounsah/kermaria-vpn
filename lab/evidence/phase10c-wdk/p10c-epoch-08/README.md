# Compilation WDK avec époque CNG — LAB_ONLY

Sources figées `0e8d29330164c6280f69f46f6fd036772e4f0858`, archive Git SHA-256 `6102BAC0A87068431EA67CEE43D8E44199739383C4875D1A9A59C581118C7133`. Dans la VM de construction déjà démarrée `KVP-WDK-BUILD-LAB`, SetupBuildEnv, SetupVSEnv, MSBuild Debug x64, MSBuild Release x64 et InfVerif `/w /v` retournent tous 0. Les deux builds affichent zéro avertissement et zéro erreur ; InfVerif indique `INF is VALID`.

Le registre prend une génération initiale non nulle issue de `BCryptGenRandom` à chaque chargement candidat ; une erreur de RNG fait échouer `DriverEntry`. `summary.json` et les binlogs conservés donnent les artefacts et diagnostics. Le SYS Release de 20 480 octets dans l'invité vaut SHA-256 `6E212180472A3EE09491D9B9E7DBDBF6ABCA9555629753B30662CC375E9D7232`.

L'époque aléatoire réduit le risque de réutiliser un ancien couple LUID/génération après rechargement ; elle n'est ni une autorisation ni une preuve de session serveur. Aucun pilote n'a été installé ou chargé, et la génération réelle n'a pas été observée sous NDIS.
