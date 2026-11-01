# Compilation WDK du pont de données non activé — LAB_ONLY

Sources figées `cac4c4f4147df513fa17690ac0009d31ff18a4ec`, archive SHA-256 `EF5B78EFEFF4B1353E4F4E94CF61C40BE55BA04641EA19D9B709CA7227517DEF`. Dans la VM de construction déjà démarrée `KVP-WDK-BUILD-LAB`, SetupBuildEnv, SetupVSEnv, MSBuild Debug x64, MSBuild Release x64 et InfVerif `/w /v` retournent tous 0. Les deux builds affichent zéro avertissement et zéro erreur ; InfVerif indique `INF is VALID`.

Le projet WDK compile 18 unités C, dont le pont expérimental poignée liée → référence temporaire de l'instance → porte TX/RX. `summary.json` et les journaux/binlogs conservent les diagnostics et empreintes ; le SYS Release de 20 480 octets vaut SHA-256 `86A842C6D842495B86040207D2B1B9ED9F7010B1C165C2849E54D1D70B5262E8`.

Ce pont n'est appelé par aucun IOCTL ni callback NDIS. La porte de données n'a aucune voie d'activation, et les IOCTL TX/RX restent refusés. Aucun pilote n'a été installé ou chargé. Le protocole NDIS de complétion de Pause et la durée de vie de l'adaptateur jusqu'à cette complétion ne sont pas prouvés par ce build.
