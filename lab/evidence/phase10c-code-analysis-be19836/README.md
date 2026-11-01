# Analyse WDK et CAB brouillon — `be19836` — LAB_ONLY

Le 1er novembre 2026, la VM de construction `KVP-WDK-BUILD-LAB`, UUID `e44d8b9f-0649-47e4-be63-065f9a761631`, a analysé une extraction neuve de l'archive Git de `be1983605f4a78975dd69497501eeb3b19d89a49`, SHA-256 vérifié dans l'invité `824F0A295C43245201DD110CEBCEA8D40A0ADDC097B4013FDE48404FA3ED4E34`. Son unique carte était sur le vSwitch de construction `Private` et Secure Boot actif. Aucun pilote n'a été installé ou chargé.

Avec EWDK `26100.6584`, WDK `10.0.26100.0`, MSVC `19.44.35209` et MSBuild `17.14.10.27608`, la reconstruction Release x64 avec `/analyze` et `DriverRecommendedRules.ruleset` retourne **0**, avec **0 avertissement et 0 erreur**. Le [journal complet](analysis.log) montre les plugins WDK et les 23 unités C, notamment `kvp_control_device_lab.c` et `kvp_session_state_lab.c` ; le [XML agrégé](nativecodeanalysis.xml) contient `<DEFECTS />`. Les 23 XML individuels et le binlog restent dans `C:\LAB_ONLY\analysis-be19836` dans l'invité. Les fichiers textuels ici ont été transférés en mémoire et vérifiés par SHA-256. Les builds Debug/Release et InfVerif du [build distinct `p10d-control-13`](../phase10c-wdk/p10d-control-13/summary.json) avaient également réussi pour cette source.

Le CAB a été créé **sans reconstruire le paquet existant**, à partir de l'INF, du SYS Release et du CAT du [paquet `p10d-control-package-13`](../phase10c-packaging/p10d-control-package-13/summary.json), et du PDB pilote Release du build correspondant. Les empreintes des quatre entrées et du SYS du build ont été vérifiées avant assemblage :

| Membre sous `KermariaLab` | SHA-256 |
|---|---|
| INF | `FFAEB053653830B728EEDE53E941E1ACDEA5C7EEF25263AB4F0A93EF9108E5E5` |
| SYS Release | `9514040A454F633631DC7B7805759BEA673FE2ECFFBB7C4CB1FF456B6131D5A5` |
| CAT | `8728E18FA76CD975D930F9179B1C543ED4192E9C063BC86E8DA2F1DFACD9070D` |
| PDB pilote Release | `C99E28940469ABBB605CD9BA215001C0A3863343C017640A3406F56B58869988` |

MakeCab, listing et extraction ont rendu **0** ; les quatre membres extraits correspondent aux empreintes ci-dessus. `C:\LAB_ONLY\cab-draft-be19836\KermariaDraft.cab` mesure 154 408 octets, SHA-256 `E93D21EA246E0E283273818CCA8CCF74C0727C42712AD7C739ECDB91B9AC0728`. Les binaires et fichiers extraits restent dans la VM. Le SYS, CAT et CAB sont non signés, le CAB n'a pas été soumis et ne prouve ni acceptation Microsoft ni fonctionnement réel. SDV et CodeQL n'ont pas été exécutés ; cette analyse ne prouve pas la sûreté des courses noyau ni ne remplace HLK ou Driver Verifier.
