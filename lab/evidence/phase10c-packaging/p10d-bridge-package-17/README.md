# Catalogue et CAB du contrôle de données — `319954b` — LAB_ONLY

Le 1er novembre 2026, le paquet a été assemblé dans la VM de construction existante `KVP-WDK-BUILD-LAB`, UUID `e44d8b9f-0649-47e4-be63-065f9a761631`, à partir du [build `p10d-bridge-dispatch-17`](../../phase10c-wdk/p10d-bridge-dispatch-17/README.md), source `319954b54fd70ae06a057d4091260485eccbbe5b`. Debug, Release et InfVerif avaient réussi. Le SYS Release a été vérifié par SHA-256 avant copie ; l'INF candidat provient du même build.

Inf2Cat `/nocat` puis génération pour `10_GE_X64,Server2025_X64` ont rendu **0**, sans erreur ni avertissement, selon le [résumé machine](summary.json). Le CAT non signé `C:\LAB_ONLY\p10d-bridge-package-17\KermariaVpnLab.cat` porte le SHA-256 `6D08B55F8EBF04C1DB64325B4C66F7A663B6A092FA41238B33DC8B719CC079FD`.

Le CAB brouillon `C:\LAB_ONLY\cab-draft-319954b\KermariaDraft.cab` mesure 162 929 octets et porte le SHA-256 `5206FB8E85FD6CB38677C1B969084D7FC071E5AF668E41AA0FBFEDC4959B6462`. MakeCab, listing et extraction ont rendu **0**. Les quatre membres extraits sous `KermariaLab` correspondent aux empreintes vérifiées avant assemblage :

| Membre | SHA-256 |
|---|---|
| INF | `FFAEB053653830B728EEDE53E941E1ACDEA5C7EEF25263AB4F0A93EF9108E5E5` |
| SYS Release | `C1918C463895C3E67BF46DF169EC9B551464C984A6F7FAFBD6CD7AB585BDC071` |
| CAT | `6D08B55F8EBF04C1DB64325B4C66F7A663B6A092FA41238B33DC8B719CC079FD` |
| PDB pilote Release | `B0B6DAD9D643E9F54CA82CB0D6A95AFA2988E912D413202759F0AC88E76E75A1` |

Le [résumé CAB](cab-summary.json), le DDF et les journaux sont archivés ici ; les binaires et fichiers extraits restent dans la VM. Aucun pilote n'a été signé, soumis, installé ou chargé. Ce contrôle de packaging ne démontre ni acceptation Microsoft ni fonctionnement Windows. Le CAB doit être reconstruit après modification des sources.
