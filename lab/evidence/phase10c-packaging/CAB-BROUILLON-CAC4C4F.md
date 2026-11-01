# CAB de répétition pour `cac4c4f` — LAB_ONLY

Le 1er novembre 2026, un CAB **brouillon non signé, non soumis et non qualifié** a été assemblé dans la VM de construction existante `KVP-WDK-BUILD-LAB`, UUID `e44d8b9f-0649-47e4-be63-065f9a761631`. PowerShell Direct a vérifié que la VM était démarrée, que son unique carte était reliée au vSwitch `Private` de construction et que Secure Boot était actif. Aucun artefact n'a été exporté vers l'hôte, aucun pilote n'a été installé ou chargé et aucun dossier de transit n'a été créé sur l'hôte.

Les entrées proviennent de la révision `cac4c4f4147df513fa17690ac0009d31ff18a4ec` : [build `p10d-bridge-09`](../phase10c-wdk/p10d-bridge-09/summary.json) et [paquet `p10d-bridge-package-09`](p10d-bridge-package-09/summary.json). Les empreintes ont été comparées avant assemblage ; le SYS du paquet a également été comparé au SYS Release du build. Le PDB est celui du pilote Release, pas `vc143.pdb`.

| Membre sous `KermariaLab` | SHA-256 |
|---|---|
| `KermariaVpnLab.inf` | `FFAEB053653830B728EEDE53E941E1ACDEA5C7EEF25263AB4F0A93EF9108E5E5` |
| `KermariaVpnLabScaffold.sys` | `86A842C6D842495B86040207D2B1B9ED9F7010B1C165C2849E54D1D70B5262E8` |
| `KermariaVpnLab.cat` | `9642F0A211DF6ECEF5547F200A413FE70EDC130E4F9DFFA9C49C5C2D561084E4` |
| `KermariaVpnLabScaffold.pdb` | `A6E36C71543DF4EAE0E07574088F7A4BEF5C8136E4F2F3F9146D3E233E735770` |

Dans l'invité, `C:\LAB_ONLY\cab-draft-p10d-bridge-09\KermariaDraft.cab` mesure 132 984 octets et porte le SHA-256 `B4BB422B8138CCE8D144F398C09600379E991707A1C302E32C5288455837819C`. MakeCab, `expand -D` et l'extraction ont chacun rendu **0**. Les quatre fichiers extraits se trouvent sous `KermariaLab` et leurs empreintes correspondent à celles du tableau. `draft.ddf`, les journaux, `summary.json` et le répertoire d'extraction `verify` restent dans ce même dossier de l'invité. La [procédure de reproduction](../phase10b-packaging/CAB-BROUILLON.md) décrit la structure DDF.

Le SYS et le CAT sont non signés ; la conformité de structure et des empreintes ne démontre ni acceptation par Microsoft ni chargement sous Windows. Toute modification du pilote impose un nouveau build et un nouveau CAB cohérent ; ce brouillon ne doit pas être soumis. La signature et la recette demeurent soumises aux conditions et autorisations déjà documentées.
