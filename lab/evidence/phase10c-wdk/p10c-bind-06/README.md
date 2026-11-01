# Compilation WDK du BIND local — LAB_ONLY

Sources figées `98d5fb60fa824c1d7fd5e786618cfeaa164a773f`, archive SHA-256 `55BD1156EC3356A058121F5D28E0551B2F0805DD13A17EA41BD4AFFEBDBBF724`. Dans la VM de construction déjà démarrée `KVP-WDK-BUILD-LAB`, SetupBuildEnv, SetupVSEnv, Debug x64, Release x64 et InfVerif `/w /v` retournent tous 0. Les deux journaux MSBuild indiquent zéro avertissement et zéro erreur ; InfVerif affiche `INF is VALID`.

Ce build compile les IOCTL candidats KVI1/KVO1 de consultation LUID→génération et KVB1 de réservation exclusive, avec droit d'écriture sur BIND. Les tests C avec doublures vérifient les formats, l'exclusivité, une génération périmée, la concurrence avec retrait/CLEANUP/CLOSE et le refus persistant de TX/RX. Ces tests ne constituent pas une authentification Windows réelle. `summary.json` contient les empreintes des SYS/PDB restés dans l'invité ; le SYS Release de 14 848 octets vaut `AE5E21FB10322B012F35694DF92D2BB0339A36A79633AE8A9E20B29A0AE37AA5`.

Le contrôle n'est pas enregistré par `DriverEntry`. BIND ne confère aucun droit d'organisation/hub/session ni accès aux données. Aucun CAT de cette révision, signature, installation, chargement, PnP ou trafic Windows n'est revendiqué. La durée de vie au déchargement et les droits effectifs du jeton restent à qualifier.
