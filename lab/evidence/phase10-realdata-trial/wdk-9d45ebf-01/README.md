# Preuve EWDK - DATA_TRIAL du commit 9d45ebf

**Ex├®cution r├®elle :** VM `KVP-WDK-BUILD-LAB`, EWDK `26100.6584`. Aucun chargement ou installation.

## Provenance
- Commit exact des sources : `9d45ebf00ab729c7df0ef0bef0711a839903b650` (voir `trial-manifest.json`).
- Dossier invit├® : `C:\LAB_ONLY\wdk-p10-trial-9d45ebf-01`.
- Source archiv├®e depuis Git et int├®gralement v├®rifi├®e par la campagne WDK standard/candidate pr├®c├®dente.
- Le premier `trial-build.cmd` comportait deux chemins de journaux coup├®s sur trois lignes ; il a ├®t├® r├®par├® et r├®ex├®cut├® **une seule fois** pour le trial.
- `trial-build.cmd` conserv├® ici est le fichier corrig├® et effectivement ex├®cut├®.

## R├®sultats du trial
| ├ël├®ment | Debug x64 | Release x64 |
|---|---:|---:|
| Code retour de MSBuild | 0 | 0 |
| Avertissements | 0 | 0 |
| Erreurs | 0 | 0 |
| Taille SYS | 50 688 octets | 50 688 octets |
- SYS Debug SHA-256 : `47F9E8DE630540A5E0BF345714617E71C1221F55C6D6EA6DF57969065498A257`.
- PDB Debug SHA-256 : `6C50CCBB98D54B6F5DFC0409D0D62F5F72848125C259DEE93B04756F1A259C5F`.
- SYS Release SHA-256 : `AAFFF98010DCD57D7909BA5A9492F77E28E0DE887814C3EB571EEA97A1670CB6`.
- PDB Release SHA-256 : `30860E67A02E80F310463A7D7C30C1147D8472C7F59D223388158646F79DF922`.
- `SignMode=Off`, aucun CAT de trial, aucun paquet sign├® ou soumis.
- Journaux complets : `trial-Debug.log`, `trial-Release.log`, `trial-Debug.binlog`, `trial-Release.binlog`, `trial-setup.log`, et les deux `.exitcode`.
- Archive de transport des 9 preuves : SHA-256 `2E3B8BC61318ADCFA509B219AEA1976A117FD1B9669F5C42F62BA1A512A2810A`, contr├┤l├®e dans le constructeur, sur SRV-01 et sur RDC-07.

## Limite critique
**Ce build porte sur 9d45ebf.** Le commit suivant `e19633a` renforce le contr├┤le `session->phase == ACTIVE` et `!drain_started` dans lÔÇÖinclude du pilote, mais **nÔÇÖest pas inclus dans le binaire compil├®**. Compiler ce HEAD exact avant tout essai sur Windows.
Ce test de compilation ne prouve ni dur├®e de vie NDIS, ni trafic RX/TX, ni prise en charge du lien Ethernet connect├®.
