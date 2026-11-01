# Paquet standard du build `e6f8ba3` — LAB_ONLY

Le 1er novembre 2026, le paquet a été assemblé dans la VM de construction existante `KVP-WDK-BUILD-LAB` à partir du [build standard `candidate-pause-21`](../../phase10c-wdk/candidate-pause-21/README.md), source `e6f8ba3e62aa20ef2b61fd58dba08e3fa33a188b`. L'INF et le SYS `KermariaVpnLabScaffold.sys` Release exact ont été vérifiés par SHA-256 avant copie. Le PDB de ce même SYS standard a été utilisé pour le CAB ; les fichiers candidats n'ont pas été utilisés.

Inf2Cat `/nocat` puis génération pour `10_GE_X64,Server2025_X64` ont rendu **0**, sans erreur ni avertissement. Le CAT non signé `C:\LAB_ONLY\standard-pause-package-21\KermariaVpnLab.cat` porte le SHA-256 `1DD70C529249449E46E7A7E7A6B1EEA806C950E282D26779FDB51D453BDDE06F`. Le dossier du paquet a été inspecté récursivement : aucun fichier `DataCandidate` ni objet `.obj` n'y était présent.

Le CAB brouillon standard `C:\LAB_ONLY\cab-standard-pause-21\KermariaStandardDraft.cab` mesure 162 890 octets et porte le SHA-256 `48271EAD40B077D8A0CF56499E458B4656ACC743903CA6E51A25A79E816267D6`. MakeCab, listing et extraction ont rendu **0** ; les quatre membres extraits sous `KermariaLab` correspondent aux empreintes vérifiées avant assemblage. Aucun fichier `DataCandidate` ni objet `.obj` n'est présent parmi ces membres.

| Membre | SHA-256 |
|---|---|
| INF | `FFAEB053653830B728EEDE53E941E1ACDEA5C7EEF25263AB4F0A93EF9108E5E5` |
| SYS standard Release | `B80735C933A2BE83553C9B46E03D80ACF797F648FFF44DCF98F37290C32E4BB0` |
| CAT | `1DD70C529249449E46E7A7E7A6B1EEA806C950E282D26779FDB51D453BDDE06F` |
| PDB pilote standard Release | `5579AB74BF30E4C519415E39EDE450897B9DA67191D7050A8232464F606D25AD` |

Les [résumés](package-summary.json), le DDF et les journaux sont archivés ici après transfert en mémoire et vérification SHA-256. Les binaires restent dans la VM. Le CAT, SYS et CAB sont non signés ; aucun pilote n'a été soumis, installé ou chargé. Ce contrôle ne démontre ni acceptation Microsoft ni fonctionnement Windows. Aucun paquet candidat n'a été généré.
