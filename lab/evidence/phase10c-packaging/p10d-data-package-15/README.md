# Catalogue et CAB du précontrôle de données — `b854fa0` — LAB_ONLY

Le 1er novembre 2026, le paquet a été assemblé dans la VM de construction existante `KVP-WDK-BUILD-LAB`, UUID `e44d8b9f-0649-47e4-be63-065f9a761631`, à partir du [build `p10d-data-preflight-15`](../../phase10c-wdk/p10d-data-preflight-15/README.md), source `b854fa01de6889520231cc2a95d2ab346d6c4300`. Debug, Release et InfVerif avaient réussi. Le SYS Release a été vérifié par SHA-256 avant copie ; l'INF candidat provient du même build.

Inf2Cat `/nocat` puis génération pour `10_GE_X64,Server2025_X64` ont rendu **0**, sans erreur ni avertissement, selon le [résumé machine](summary.json). Le CAT non signé `C:\LAB_ONLY\p10d-data-package-15\KermariaVpnLab.cat` porte le SHA-256 `0C3541E491E440AD7C1860674B2010AC9DBE712A205A86E97CA21FB8B1BA60C9`.

Le CAB brouillon `C:\LAB_ONLY\cab-draft-b854fa0\KermariaDraft.cab` mesure 156 337 octets et porte le SHA-256 `BEB5CD5AA10CFC0822A5BDAD031FC9024822BB05C3130C6F74CC67EFE9C053BD`. MakeCab, listing et extraction ont rendu **0**. Les quatre membres extraits sous `KermariaLab` correspondent aux empreintes vérifiées avant assemblage :

| Membre | SHA-256 |
|---|---|
| INF | `FFAEB053653830B728EEDE53E941E1ACDEA5C7EEF25263AB4F0A93EF9108E5E5` |
| SYS Release | `39BC018F6EA4C3124AFA2BEBA2B66403619B2AFCFFBC61F9FE2689D31D4A6F36` |
| CAT | `0C3541E491E440AD7C1860674B2010AC9DBE712A205A86E97CA21FB8B1BA60C9` |
| PDB pilote Release | `F1868959D656FE5A198404C0C9FE43DD6C047B5E57F906AC006A2A1047B67D19` |

Le [résumé CAB](cab-summary.json), le DDF et les journaux sont archivés ici ; les binaires et fichiers extraits restent dans la VM. Aucun pilote n'a été signé, soumis, installé ou chargé. Ce contrôle de packaging ne démontre ni acceptation Microsoft ni fonctionnement Windows. Le CAB doit être reconstruit après modification des sources.
