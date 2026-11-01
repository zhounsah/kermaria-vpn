# Compilation WDK du contrôle candidat — LAB_ONLY

Sources figées : `989e3191445ebaf8d33f51ea41502a6af421e825` ; archive Git SHA-256 `B2D7ABA771D90C3C6263B2981CBA3875C3BDAAA3A3735609D0C31BB35F67717F`. Dans la VM de construction déjà démarrée `KVP-WDK-BUILD-LAB`, les initialisations EWDK, les builds Debug/Release x64 et InfVerif `/w /v` ont tous retourné 0. Les deux journaux MSBuild affichent zéro avertissement et zéro erreur ; InfVerif affiche `INF is VALID`.

`summary.json` contient les empreintes SHA-256 des SYS/PDB créés dans l'invité, dont le SYS Release `5DD14FFF6E4663DB4BF3826928F119199E42BE6EE5DD4B1D680572DC117FD1B7`. Les journaux et binlogs complets sont conservés ici. Aucun SYS/CAT n'a été exporté ni signé ; aucune installation, ouverture de contrôle, carte PnP ou trame Windows n'a été testée. L'objet de contrôle n'est toujours pas enregistré par `DriverEntry` ; la compilation ne valide ni le jeton réel du service ni le rundown à l'unload.
