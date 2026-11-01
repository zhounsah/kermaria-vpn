# Builds standard et purge candidate — `dad431e` — LAB_ONLY

Le 1er novembre 2026, les deux variantes du commit `dad431e3981f2e1c7b8d4dd79be8a3733e2cfc84` ont été compilées successivement dans une même extraction neuve dans la VM de construction `KVP-WDK-BUILD-LAB`, UUID `e44d8b9f-0649-47e4-be63-065f9a761631`. L'archive Git vérifiée dans l'invité porte le SHA-256 `157A2FBCBB063302087569BEAF12FE75637B418F436E60513A1D5D7046401128`. L'unique carte était sur le vSwitch de construction `Private` et Secure Boot actif.

Les quatre builds Debug/Release x64 ont rendu **0**, chacun avec **0 avertissement et 0 erreur**. InfVerif `/w /v` sur l'INF standard a rendu **0**, `INF is VALID`. Les logs, propriétés, codes et [résumé](summary.json) sont archivés ici après transfert en mémoire et vérification SHA-256 ; binlogs et SYS restent dans la VM.

| Variante | SYS et SHA-256 |
|---|---|
| Standard Debug | `KermariaVpnLabScaffold.sys` : `E831F394000E1AA16D899A6EE14D910B15FFE7B06B65B01FD2D1194A91512EA5` |
| Standard Release | `KermariaVpnLabScaffold.sys` : `C4BF515C2B728E442D395A2DBA79201E6096B2AF80153F15FB4620B0E8B2C4C5` |
| Candidat Debug | `KermariaVpnLabDataCandidate.sys` : `4696D3339B57690F41A439EBF49420F41A687C389091516FA34C3759B76F3A5D` |
| Candidat Release | `KermariaVpnLabDataCandidate.sys` : `7CF3B6D092B00B8C782BC53D760D375E113B72C3DC67B5E0210E31C833DC5891` |

Les logs montrent les définitions candidates uniquement pour la variante candidate et des chemins d'objets et SYS distincts. Les répertoires standard contiennent 24 objets et les candidats 25 ; `ndis_data_candidate_lab.obj` n'existe que côté candidat. L'inspection `dumpbin /symbols` des objets Debug et Release a trouvé `KvpAdapterCandidatePurge` défini dans `ndis_skeleton.obj` candidat et référencé par `kvp_control_device_lab.obj` candidat ; ce symbole est absent de ces deux objets standard. L'inspection `/symbols` des deux SYS Release n'expose pas ce symbole, y compris dans le candidat : elle ne permet donc pas de conclure directement sur le contenu du SYS lié. Le log de linkage standard ne contient pas l'objet exclusivement candidat. Un override `OutDir` non isolé a été refusé avec code **1**.

Aucun CAT ou CAB candidat n'a été généré ; aucun pilote n'a été signé, soumis, installé ou chargé. Ces preuves de compilation et d'objets ne démontrent ni exécution de la purge en noyau ni trafic Windows réel.
