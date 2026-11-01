# Paquet standard du build `c101ec2` — LAB_ONLY

Le 1er novembre 2026, le paquet a été assemblé dans la VM de construction existante `KVP-WDK-BUILD-LAB` à partir du [build standard `candidate-rx-24`](../../phase10c-wdk/candidate-rx-24/README.md), source `c101ec28a6bb7aeac97a4fcdd54b432cfeeba621`. L'INF et le SYS `KermariaVpnLabScaffold.sys` Release exact ont été vérifiés par SHA-256 avant copie. Le PDB de ce même SYS standard a été utilisé pour le CAB ; les fichiers candidats n'ont pas été utilisés.

Inf2Cat `/nocat` puis génération pour `10_GE_X64,Server2025_X64` ont rendu **0**, sans erreur ni avertissement. Le CAT non signé `C:\LAB_ONLY\standard-rx-package-24\KermariaVpnLab.cat` porte le SHA-256 `57DD7909ACE2B480C8811F05C4E2F7B67FF5F73ABE383CBBD73852D527CC8CEA`. Le dossier du paquet a été inspecté récursivement : aucun fichier `DataCandidate` ni objet `.obj` n'y était présent.

Le CAB brouillon standard `C:\LAB_ONLY\cab-standard-rx-24\KermariaStandardDraft.cab` mesure 162 169 octets et porte le SHA-256 `BF56BBA5B779004EB0B62B1154F521F3DBA7253B94E414970A3DC0B2949C8217`. MakeCab, listing et extraction ont rendu **0** ; les quatre membres extraits sous `KermariaLab` correspondent aux empreintes vérifiées avant assemblage. Aucun fichier `DataCandidate` ni objet `.obj` n'est présent parmi ces membres.

| Membre | SHA-256 |
|---|---|
| INF | `FFAEB053653830B728EEDE53E941E1ACDEA5C7EEF25263AB4F0A93EF9108E5E5` |
| SYS standard Release | `6832D71D74D2C6B6FB0C71F04A7EBE254D88973CB50AC3C47F6EE5321975B897` |
| CAT | `57DD7909ACE2B480C8811F05C4E2F7B67FF5F73ABE383CBBD73852D527CC8CEA` |
| PDB pilote standard Release | `66E15C8FC6819149ED2DADA06CFC64E0BD79BDC2C926E6A8CD40EF53605ECED2` |

Les [résumés](package-summary.json), le DDF et les journaux sont archivés ici après transfert en mémoire et vérification SHA-256. Les binaires restent dans la VM. Le CAT, SYS et CAB sont non signés ; aucun pilote n'a été soumis, installé ou chargé. Ce contrôle ne démontre ni acceptation Microsoft ni fonctionnement Windows. Aucun paquet candidat n'a été généré.
