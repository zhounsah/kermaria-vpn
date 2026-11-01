# Paquet standard du build `a0462a2` — LAB_ONLY

Le 1er novembre 2026, le paquet a été assemblé dans la VM de construction existante `KVP-WDK-BUILD-LAB` à partir du [build standard `candidate-bridge-26`](../../phase10c-wdk/candidate-bridge-26/README.md), source `a0462a2aee8d93d2ef69465173cfed054c200987`. L'INF et le SYS `KermariaVpnLabScaffold.sys` Release exact ont été vérifiés par SHA-256 avant copie. Le PDB de ce même SYS standard a été utilisé pour le CAB ; les fichiers candidats n'ont pas été utilisés.

Inf2Cat `/nocat` puis génération pour `10_GE_X64,Server2025_X64` ont rendu **0**, sans erreur ni avertissement. Le CAT non signé `C:\LAB_ONLY\standard-bridge-package-26\KermariaVpnLab.cat` porte le SHA-256 `8D1C5C6B8421AB25546104347DFE76E082136CC155A85DD673DE6EEDB2798A2F`. Le dossier du paquet a été inspecté récursivement : aucun fichier `DataCandidate` ni objet `.obj` n'y était présent.

Le CAB brouillon standard `C:\LAB_ONLY\cab-standard-bridge-26\KermariaStandardDraft.cab` mesure 163 073 octets et porte le SHA-256 `9CEB38F7D5639D0A54A27DDA55EACAC56C8BC6AF14EE08F9FBAF26822744B25F`. MakeCab, listing et extraction ont rendu **0** ; les quatre membres extraits sous `KermariaLab` correspondent aux empreintes vérifiées avant assemblage. Aucun fichier `DataCandidate` ni objet `.obj` n'est présent parmi ces membres.

| Membre | SHA-256 |
|---|---|
| INF | `FFAEB053653830B728EEDE53E941E1ACDEA5C7EEF25263AB4F0A93EF9108E5E5` |
| SYS standard Release | `03EE94AE7EB6983EE1662F5A56DC673B27A59F4DF3075D848015869FCA95BAAB` |
| CAT | `8D1C5C6B8421AB25546104347DFE76E082136CC155A85DD673DE6EEDB2798A2F` |
| PDB pilote standard Release | `C3CA129D87E9A90F4D3D30D229CB4C46DEFFFF2144E6012BCC5E14FB76E75E81` |

Les [résumés](package-summary.json), le DDF et les journaux sont archivés ici après transfert en mémoire et vérification SHA-256. Les binaires restent dans la VM. Le CAT, SYS et CAB sont non signés ; aucun pilote n'a été soumis, installé ou chargé. Ce contrôle ne démontre ni acceptation Microsoft ni fonctionnement Windows. Aucun paquet candidat n'a été généré.
