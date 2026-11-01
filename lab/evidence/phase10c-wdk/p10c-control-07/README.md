# Compilation WDK avec objet de contrôle enregistré dans le code — LAB_ONLY

Sources figées `f590a0b6b0d0b13bd7ae95374d8b3238e082fa54`, archive Git SHA-256 `91F9E236B2AD6A10A108795BC0FA4B4E155B41073170184E42A121ED7DF71BBA`. Le script a exécuté SetupBuildEnv, SetupVSEnv, MSBuild Debug x64, MSBuild Release x64 et InfVerif `/w /v` dans la VM de construction déjà démarrée `KVP-WDK-BUILD-LAB` ; tous les codes sont 0. Les deux builds affichent zéro avertissement et zéro erreur ; InfVerif indique `INF is VALID`.

`DriverEntry` appelle désormais le candidat `NdisRegisterDeviceEx` après l'enregistrement du miniport, et `MiniportUnload` prépare son désenregistrement. TX/RX restent refusés. Les journaux et binlogs sont conservés ; `summary.json` donne les empreintes des SYS/PDB dans l'invité. Le SYS Release de 20 480 octets vaut SHA-256 `593F74250EAF28060A47D5E8957F3F332C2B011838C076065EE7D18742304EC2`.

**Aucun pilote n'a été installé ou chargé** : l'exécution de `DriverEntry`, du contrôle, de `MiniportUnload`, des jetons, de PnP et des trames n'est pas validée par ce build. La fin des callbacks au déchargement doit être vérifiée sur une VM autorisée avant de considérer G1 démontré en exécution.
