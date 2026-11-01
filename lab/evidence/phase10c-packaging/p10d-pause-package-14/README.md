# Catalogue et CAB du candidat Pause — `1dfe29e` — LAB_ONLY

Le 1er novembre 2026, le paquet a été assemblé dans la VM de construction existante `KVP-WDK-BUILD-LAB`, UUID `e44d8b9f-0649-47e4-be63-065f9a761631`, à partir du [build `p10d-pause-candidate-14`](../../phase10c-wdk/p10d-pause-candidate-14/README.md), source `1dfe29e2d2fbc763fbe9ab2235b25deae2303bb5`. Le build Debug et Release ainsi qu'InfVerif avaient réussi. Le SYS Release du build a été vérifié par SHA-256 avant copie ; l'INF candidat provient du même build.

Inf2Cat `/nocat` puis génération pour `10_GE_X64,Server2025_X64` ont rendu **0**, sans erreur ni avertissement, comme indiqué dans le [résumé machine](summary.json). Le CAT non signé `C:\LAB_ONLY\p10d-pause-package-14\KermariaVpnLab.cat` porte le SHA-256 `5E7321689DADADB9626D3AD138E020ABD8CF6F1BD495EE271CD29522BC28384D`.

Le CAB brouillon `C:\LAB_ONLY\cab-draft-1dfe29e\KermariaDraft.cab` mesure 153 615 octets et porte le SHA-256 `A626149C93CB384160D1706AB5D17CB381A454C1C805D3B7394991C2DD03547C`. MakeCab, listing et extraction ont rendu **0**. Les quatre membres extraits sous `KermariaLab` correspondent aux empreintes vérifiées avant assemblage :

| Membre | SHA-256 |
|---|---|
| INF | `FFAEB053653830B728EEDE53E941E1ACDEA5C7EEF25263AB4F0A93EF9108E5E5` |
| SYS Release | `4953F63C11DD8113AC397B16F949741C3C821943E8D92B48594DE00E65A7F3EF` |
| CAT | `5E7321689DADADB9626D3AD138E020ABD8CF6F1BD495EE271CD29522BC28384D` |
| PDB pilote Release | `0FA4F8334B571BF87E3443E07632EBE4652D9A4D8561DD1D7B3E656243F44F6B` |

Le [résumé CAB](cab-summary.json), le DDF et les journaux sont archivés ici ; les binaires et les fichiers extraits restent dans la VM. Aucun pilote n'a été signé, soumis, installé ou chargé. Le candidat Pause n'est pas raccordé à `MiniportPause` et la course de complétion reste non résolue : le résultat de packaging ne démontre pas son fonctionnement ni son acceptation Windows. Ce CAB est un brouillon de répétition, à reconstruire après modification des sources.
