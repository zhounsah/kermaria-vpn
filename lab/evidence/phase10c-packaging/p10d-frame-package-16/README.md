# Catalogue et CAB des bornes de trames — `f3945b9` — LAB_ONLY

Le 1er novembre 2026, le paquet a été assemblé dans la VM de construction existante `KVP-WDK-BUILD-LAB`, UUID `e44d8b9f-0649-47e4-be63-065f9a761631`, à partir du [build `p10d-frame-bounds-16`](../../phase10c-wdk/p10d-frame-bounds-16/README.md), source `f3945b9cba95d3b0605a2039c9634f6a072e0c60`. Debug, Release et InfVerif avaient réussi. Le SYS Release a été vérifié par SHA-256 avant copie ; l'INF candidat provient du même build.

Inf2Cat `/nocat` puis génération pour `10_GE_X64,Server2025_X64` ont rendu **0**, sans erreur ni avertissement, selon le [résumé machine](summary.json). Le CAT non signé `C:\LAB_ONLY\p10d-frame-package-16\KermariaVpnLab.cat` porte le SHA-256 `EE5C97AF984BED623D1875EDACEEEAC37206BB4A1E5B89C113B2F447109F85DF`.

Le CAB brouillon `C:\LAB_ONLY\cab-draft-f3945b9\KermariaDraft.cab` mesure 157 421 octets et porte le SHA-256 `7FF29B912E26659ECD5BBF563B9CF4AA72281CDEF8CDB8E3DBA2DBF3E737BBD9`. MakeCab, listing et extraction ont rendu **0**. Les quatre membres extraits sous `KermariaLab` correspondent aux empreintes vérifiées avant assemblage :

| Membre | SHA-256 |
|---|---|
| INF | `FFAEB053653830B728EEDE53E941E1ACDEA5C7EEF25263AB4F0A93EF9108E5E5` |
| SYS Release | `9C2B72F75855F040F284C245D981A30DAB522FEFBC3CDDB6B86A3977151E599A` |
| CAT | `EE5C97AF984BED623D1875EDACEEEAC37206BB4A1E5B89C113B2F447109F85DF` |
| PDB pilote Release | `C022342B564888A0564DE4BE6FEEFF9B42933916D7D3149D6D7BA7A8BD52B220` |

Le [résumé CAB](cab-summary.json), le DDF et les journaux sont archivés ici ; les binaires et fichiers extraits restent dans la VM. Aucun pilote n'a été signé, soumis, installé ou chargé. Ce contrôle de packaging ne démontre ni acceptation Microsoft ni fonctionnement Windows. Le CAB doit être reconstruit après modification des sources.
