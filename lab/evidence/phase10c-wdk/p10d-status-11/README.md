# Compilation WDK du contrat de statuts de données — LAB_ONLY

Sources figées `de6a75cc8f548da11b54ac2f8be293e7fba3763d`, archive Git SHA-256 `EF10E1E8A107860F3758D0AF8F05C5C19D3A4A6E83F38AE0AE0D4FE5D9907940`. Dans la VM de construction déjà démarrée `KVP-WDK-BUILD-LAB`, SetupBuildEnv, SetupVSEnv, MSBuild Debug x64, MSBuild Release x64 et InfVerif `/w /v` retournent tous 0. Les deux builds affichent zéro avertissement et zéro erreur ; InfVerif indique `INF is VALID`.

Le projet compile 20 unités C, dont la file distinguant vide/court/trame/fermée et le traducteur de statuts NTSTATUS candidat. Ces fonctions ne sont pas raccordées aux IOCTL TX/RX, qui restent refusés. `summary.json` et les journaux/binlogs conservent les diagnostics et empreintes ; le SYS Release de 22 528 octets dans l'invité vaut SHA-256 `8DE53F93911DED8EAEB7434016B8844E485468E4D2F2A124D861881E1946DD7B`.

Aucun pilote n'a été installé ou chargé. La traduction compilée ne prouve ni admission de session/organisation, ni révocation, ni complétion NDIS de Pause, ni trafic Windows.
