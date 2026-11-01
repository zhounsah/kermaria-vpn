# Paquet standard du build `4be7488` — LAB_ONLY

Le 1er novembre 2026, le paquet a été assemblé dans la VM de construction existante `KVP-WDK-BUILD-LAB` à partir du [build standard `candidate-rx-23`](../../phase10c-wdk/candidate-rx-23/README.md), source `4be7488fe50bac5603128d5165330b241c28d178`. L'INF et le SYS `KermariaVpnLabScaffold.sys` Release exact ont été vérifiés par SHA-256 avant copie. Le PDB de ce même SYS standard a été utilisé pour le CAB ; les fichiers candidats n'ont pas été utilisés.

Inf2Cat `/nocat` puis génération pour `10_GE_X64,Server2025_X64` ont rendu **0**, sans erreur ni avertissement. Le CAT non signé `C:\LAB_ONLY\standard-rx-package-23\KermariaVpnLab.cat` porte le SHA-256 `9E02DDD64DE04C43CC24321D642C4AA71C22622B49DFA410F387CC4053A5885A`. Le dossier du paquet a été inspecté récursivement : aucun fichier `DataCandidate` ni objet `.obj` n'y était présent.

Le CAB brouillon standard `C:\LAB_ONLY\cab-standard-rx-23\KermariaStandardDraft.cab` mesure 162 994 octets et porte le SHA-256 `BFD82EF9195862E5F1D3B63F688131E21EDE0701B452BCF15AA979590401B26C`. MakeCab, listing et extraction ont rendu **0** ; les quatre membres extraits sous `KermariaLab` correspondent aux empreintes vérifiées avant assemblage. Aucun fichier `DataCandidate` ni objet `.obj` n'est présent parmi ces membres.

| Membre | SHA-256 |
|---|---|
| INF | `FFAEB053653830B728EEDE53E941E1ACDEA5C7EEF25263AB4F0A93EF9108E5E5` |
| SYS standard Release | `6A633CABD99AF2CEC23494728DF7956D6D1FE263A9BC833A7CA714D0F388991E` |
| CAT | `9E02DDD64DE04C43CC24321D642C4AA71C22622B49DFA410F387CC4053A5885A` |
| PDB pilote standard Release | `EECE2523DAAFE811694F7E004EC84A9DD229684CBA5870A82803934DB05E5B2F` |

Les [résumés](package-summary.json), le DDF et les journaux sont archivés ici après transfert en mémoire et vérification SHA-256. Les binaires restent dans la VM. Le CAT, SYS et CAB sont non signés ; aucun pilote n'a été soumis, installé ou chargé. Ce contrôle ne démontre ni acceptation Microsoft ni fonctionnement Windows. Aucun paquet candidat n'a été généré.
