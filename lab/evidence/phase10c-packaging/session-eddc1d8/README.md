# Catalogue et CAB de répétition — `eddc1d8` — LAB_ONLY

Le 1er novembre 2026, le paquet a été assemblé dans la VM de construction `KVP-WDK-BUILD-LAB`, UUID `e44d8b9f-0649-47e4-be63-065f9a761631`, à partir du [build exact et analysé `eddc1d8`](../../phase10c-code-analysis-eddc1d8/README.md). L'unique carte de la VM était reliée au vSwitch de construction `Private` et Secure Boot actif. Les empreintes du SYS et du PDB pilote Release ont été comparées au résumé de build avant copie ; l'INF candidat validé par InfVerif a été vérifié avant assemblage. Aucun fichier binaire n'a été exporté vers l'hôte et aucun pilote installé ou chargé.

Inf2Cat a réussi `/nocat` puis la génération pour `10_GE_X64,Server2025_X64` : codes **0**, aucune erreur ni aucun avertissement. Le catalogue `C:\LAB_ONLY\p10c-session-package-eddc1d8\KermariaVpnLab.cat` est **non signé**, SHA-256 `809182748CD4CA9BFBEF37FADC0F753585A6333EA0D617B9502CF20FE1EC6821`. Le SYS Release correspondant est non signé, SHA-256 `A1C3BB5AFF73703637CB63981BE72A231720400DB508C9CE684D18008B934C44`. Les [journaux Inf2Cat](Inf2Cat.log) et le [résumé](package-summary.json) sont conservés ici.

Un CAB brouillon a été créé dans `C:\LAB_ONLY\cab-draft-eddc1d8\KermariaDraft.cab`, taille 137 620 octets, SHA-256 `23A7DC1E7070597AA8256FC660939E0D54E9C2B2592B4863C90DBD38D2B4E22B`. MakeCab, listing et extraction ont rendu **0**. Les quatre membres extraits sont sous `KermariaLab` et leurs SHA-256 correspondent aux entrées vérifiées :

| Membre | SHA-256 |
|---|---|
| INF | `FFAEB053653830B728EEDE53E941E1ACDEA5C7EEF25263AB4F0A93EF9108E5E5` |
| SYS Release | `A1C3BB5AFF73703637CB63981BE72A231720400DB508C9CE684D18008B934C44` |
| CAT | `809182748CD4CA9BFBEF37FADC0F753585A6333EA0D617B9502CF20FE1EC6821` |
| PDB pilote Release | `D65F63896F8C7BF476FC3CDA37760C8CC55216AF43F486875793009BF30E0824` |

Le [résumé CAB](cab-summary.json), le DDF et les journaux de listing/extraction sont archivés ici après transfert en mémoire et vérification SHA-256. Les binaires restent dans la VM. Le CAB n'a été ni signé ni soumis ; Inf2Cat et l'analyse statique ne prouvent ni acceptation Microsoft ni fonctionnement Windows. Une modification du pilote exige un nouveau paquet correspondant.
