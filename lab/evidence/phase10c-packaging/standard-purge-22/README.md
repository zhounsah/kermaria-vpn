# Paquet standard du build `dad431e` — LAB_ONLY

Le 1er novembre 2026, le paquet a été assemblé dans la VM de construction existante `KVP-WDK-BUILD-LAB` à partir du [build standard `candidate-purge-22`](../../phase10c-wdk/candidate-purge-22/README.md), source `dad431e3981f2e1c7b8d4dd79be8a3733e2cfc84`. L'INF et le SYS `KermariaVpnLabScaffold.sys` Release exact ont été vérifiés par SHA-256 avant copie. Le PDB de ce même SYS standard a été utilisé pour le CAB ; les fichiers candidats n'ont pas été utilisés.

Inf2Cat `/nocat` puis génération pour `10_GE_X64,Server2025_X64` ont rendu **0**, sans erreur ni avertissement. Le CAT non signé `C:\LAB_ONLY\standard-purge-package-22\KermariaVpnLab.cat` porte le SHA-256 `D72DC564EDE979B04CAED8C40172F29AA0CE8F5AA085D0B21B9AC310A9EECD61`. Le dossier du paquet a été inspecté récursivement : aucun fichier `DataCandidate` ni objet `.obj` n'y était présent.

Le CAB brouillon standard `C:\LAB_ONLY\cab-standard-purge-22\KermariaStandardDraft.cab` mesure 163 387 octets et porte le SHA-256 `9110996A3466D692316994B1A576B641BC22FFA9C8D6BDDAEB8F48F49799A24F`. MakeCab, listing et extraction ont rendu **0** ; les quatre membres extraits sous `KermariaLab` correspondent aux empreintes vérifiées avant assemblage. Aucun fichier `DataCandidate` ni objet `.obj` n'est présent parmi ces membres.

| Membre | SHA-256 |
|---|---|
| INF | `FFAEB053653830B728EEDE53E941E1ACDEA5C7EEF25263AB4F0A93EF9108E5E5` |
| SYS standard Release | `C4BF515C2B728E442D395A2DBA79201E6096B2AF80153F15FB4620B0E8B2C4C5` |
| CAT | `D72DC564EDE979B04CAED8C40172F29AA0CE8F5AA085D0B21B9AC310A9EECD61` |
| PDB pilote standard Release | `1E13E0B6BB76D0BED0425E57C2DF9E4EF50A9D86B1A96999ECE94BFC5B7DAD0F` |

Les [résumés](package-summary.json), le DDF et les journaux sont archivés ici après transfert en mémoire et vérification SHA-256. Les binaires restent dans la VM. Le CAT, SYS et CAB sont non signés ; aucun pilote n'a été soumis, installé ou chargé. Ce contrôle ne démontre ni acceptation Microsoft ni fonctionnement Windows. Aucun paquet candidat n'a été généré.
