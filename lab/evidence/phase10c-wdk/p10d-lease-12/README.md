# Compilation WDK du modèle de bail non activé — LAB_ONLY

Sources figées `e60ff2210aa4383543d68e671b8334d3cb6a3ed6`, archive Git SHA-256 `9F6BEA2F0B3828DA24222F6E5A41F3AEEAD13ADBEC116949C17B86AEB01DD4C7`. Dans la VM de construction déjà démarrée `KVP-WDK-BUILD-LAB`, SetupBuildEnv, SetupVSEnv, MSBuild Debug x64, MSBuild Release x64 et InfVerif `/w /v` retournent tous 0. Les deux builds affichent zéro avertissement et zéro erreur ; InfVerif indique `INF is VALID`.

Le projet compile 21 unités C, dont un bail de session par contexte fichier lié, avec échéance monotone bornée. Les tests avec doublures couvrent expiration, renouvellement, nonce, concurrence et révocation terminale. `summary.json` et les journaux/binlogs conservent les diagnostics et empreintes ; le SYS Release de 22 528 octets dans l'invité vaut SHA-256 `1405E0B20504DA6E886C241F20095F8F9124D2186F6F17F361FFEA3C84394936`.

Le bail n'est appelé par aucun IOCTL ni chemin de données ; `Inspect` ne donne qu'un instantané, sans permis de trame. Aucun pilote n'a été installé ou chargé. L'admission serveur, le timer de révocation, le drainage des opérations et la complétion NDIS de Pause restent non développés ou non prouvés en exécution.
