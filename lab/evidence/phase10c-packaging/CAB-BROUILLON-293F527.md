# CAB de répétition pour `293f527` — LAB_ONLY

Le 1er novembre 2026, le CAB **brouillon non signé et non soumis** de la révision `293f527781bf85190f70078e6414eed4f56f06a0` a été assemblé dans la VM de construction existante `KVP-WDK-BUILD-LAB`, UUID `e44d8b9f-0649-47e4-be63-065f9a761631`. PowerShell Direct a vérifié sa mise en marche, son unique carte sur le vSwitch `Private` de construction et Secure Boot actif. Aucun binaire n'a été exporté vers l'hôte, aucun dossier de transit créé sur l'hôte et aucun pilote installé ou chargé.

Les quatre entrées proviennent du [build `p10c-identity-10`](../phase10c-wdk/p10c-identity-10/summary.json) et du [paquet `p10c-identity-package-10`](p10c-identity-package-10/summary.json). Leurs empreintes ont été vérifiées avant assemblage ; le SYS du paquet a aussi été comparé au SYS Release du build. Le PDB est celui du pilote Release.

| Membre sous `KermariaLab` | SHA-256 |
|---|---|
| `KermariaVpnLab.inf` | `FFAEB053653830B728EEDE53E941E1ACDEA5C7EEF25263AB4F0A93EF9108E5E5` |
| `KermariaVpnLabScaffold.sys` | `C76B515D0BD3EB28717D66877D6E63772D136236B87887862D045CB049B2B400` |
| `KermariaVpnLab.cat` | `F9A1F7A4AA818C59CAD88EAA85CF70446B1710D244FE9A2E857D400D6EB61925` |
| `KermariaVpnLabScaffold.pdb` | `BE493CD8653D80E460AEF84D82B9CF5740076AB8089EAFF4F55C110E7E0ED6E6` |

Dans l'invité, `C:\LAB_ONLY\cab-draft-p10c-identity-10\KermariaDraft.cab` mesure 138 667 octets et porte le SHA-256 `64DC1D09280E87F0D1B6056E82977239473F812270B6D7D7DA8EE89F246109BF`. MakeCab, `expand -D` et l'extraction ont rendu **0** ; les quatre fichiers extraits sont sous `KermariaLab` et leurs empreintes concordent. Le DDF, les journaux, `summary.json` et les fichiers extraits restent dans ce dossier de la VM. La [procédure de reproduction](../phase10b-packaging/CAB-BROUILLON.md) décrit la structure DDF.

Le SYS et le CAT sont non signés. Ce contrôle ne démontre ni acceptation Microsoft ni chargement Windows. Une modification du pilote exige un nouveau build et un CAB correspondant ; ce brouillon ne doit pas être soumis.
