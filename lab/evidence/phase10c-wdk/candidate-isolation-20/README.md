# Isolation des builds standard et candidat — `d4f6ebb` — LAB_ONLY

Le 1er novembre 2026, les deux variantes du commit `d4f6ebb` ont été compilées successivement dans **une même extraction neuve** dans la VM de construction `KVP-WDK-BUILD-LAB`, UUID `e44d8b9f-0649-47e4-be63-065f9a761631`. L'archive transférée en mémoire a été vérifiée dans l'invité : SHA-256 `207887DD528C24418A89368AB6B47C8DDB9E6639BD0816308DC0263E91469AF4`. L'unique carte était sur le vSwitch de construction `Private` et Secure Boot actif. L'EWDK est `26100.6584`, WDK `10.0.26100.0`, MSVC `19.44.35209` et MSBuild `17.14.10.27608`.

Les quatre builds Debug/Release x64 ont rendu **0**, chacun avec **0 avertissement et 0 erreur**. La copie de l'INF standard a passé InfVerif `/w /v` : **0**, `INF is VALID`, SHA-256 `FFAEB053653830B728EEDE53E941E1ACDEA5C7EEF25263AB4F0A93EF9108E5E5`. Les logs et codes sont archivés ici après transfert en mémoire et vérification SHA-256 ; les binlogs et SYS restent dans la VM.

| Variante | `OutDir` et `IntDir` évalués, sous `source\windows\driver` | SYS produit et SHA-256 |
|---|---|---|
| Standard Debug | `x64\Debug` | `KermariaVpnLabScaffold.sys` : `7DA287F15930FD9806FFE6B07805CD559528A5A50C46187F63596DC16CD7BF1B` |
| Standard Release | `x64\Release` | `KermariaVpnLabScaffold.sys` : `F37BB561D43934B905706AA8AFB2911198317C43275A57442CAEAE81352CA618` |
| Candidat Debug | `LAB_ONLY_CANDIDATE\bin\x64\Debug` et `LAB_ONLY_CANDIDATE\obj\x64\Debug` | `KermariaVpnLabDataCandidate.sys` : `5C26E26461273439688810C4898010C7B62546A687BAC759D67ED34B4934300C` |
| Candidat Release | `LAB_ONLY_CANDIDATE\bin\x64\Release` et `LAB_ONLY_CANDIDATE\obj\x64\Release` | `KermariaVpnLabDataCandidate.sys` : `561AF6906AFEA89AFE796351EFDCBDCE7E32AEF14D91329179F28E80CB421685` |

Les quatre fichiers `*-properties.json` contiennent les sorties de `-getProperty:OutDir,IntDir,TargetName,TargetPath`. Les logs montrent les chemins réels `/Fo` du compilateur et `/OUT` du linker correspondant à ces dossiers. Les deux définitions `KVP_LAB_DATA_CANDIDATE=1` et `KVP_LAB_CANDIDATE_ISOLATED=1` apparaissent dans les invocations candidates, absentes des invocations standard. Pour chaque configuration, 24 objets standard et 25 objets candidats ont été observés : `ndis_data_candidate_lab.obj` n'existe que dans le dossier candidat ; aucun fichier nommé `*DataCandidate*` n'a été trouvé dans le dossier standard, ni `*Scaffold*` dans les dossiers candidats examinés.

Une tentative de build candidat avec `OutDir=C:\LAB_ONLY\candidate-isolation-20\unsafe\` a été refusée avec code **1** et l'erreur `LAB_ONLY : sortie candidate non isolee ; build refuse.` Aucun dossier `unsafe` n'a été créé. Cette vérification couvre cet override précis ; d'autres overrides ne sont pas déduits de ce résultat.

Après les builds, la production du résumé JSON automatique a été interrompue lors de la sérialisation des objets PowerShell. Les propriétés, logs et codes avaient déjà été écrits ; ils ont été relus directement et sont conservés ici. Aucun CAT ou CAB candidat n'a été généré ; aucun pilote n'a été signé, soumis, installé ou chargé. Cette preuve concerne la séparation des artefacts observés et ne démontre ni fonctionnement réseau ni sûreté des courses noyau.
