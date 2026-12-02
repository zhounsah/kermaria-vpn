# Attribution AF_UNIX — expérience locale Windows

Le 2 décembre 2026, deux processus de fixture locaux ont été utilisés : un socket AF_UNIX lié et un socket non lié. L'inventaire Windows, `DuplicateHandle` et `getsockname` ont retrouvé le chemin exact dans le PID lié, pour le handle annoncé par la fixture. Aucun handle correspondant n'a été retrouvé dans l'autre processus.

Ce résultat est **partiel** : un handle de chaque processus a dépassé le délai et deux requêtes `NtQueryObject` ont échoué. Le résultat négatif ne démontre donc pas une absence exhaustive, ni l'exclusivité du socket. Aucune opération WFP, aucun pilote tiers et aucune VM n'ont été utilisés.

Les trois fichiers copiés sans modification depuis le dossier temporaire du spécialiste sont :

| Fichier | SHA-256 |
|---|---|
| `afunix-handle-result-v3.json` | `565CE89C9AB84ABEEC415BAEEA12CA9DBF3BFD82BECDE99634468298A7BDBE52` |
| `afunix_handle_experiment.py` | `D044BB742C3D239D94A902E5B5D73BE018BF5332716A40BC79883F5DFE4BE976` |
| `afunix_fixture_child.ps1` | `C7749C2A9520DD6A6053D3635FCCD317703648DA24BD40EA321ECCE78485B3D2` |
