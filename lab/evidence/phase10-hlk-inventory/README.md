# Disponibilité des outils WDK et HLK — LAB_ONLY

Le 1er novembre 2026 à 05:12 CET, la VM de construction existante `KVP-WDK-BUILD-LAB`, UUID `e44d8b9f-0649-47e4-be63-065f9a761631`, a été interrogée en lecture seule via PowerShell Direct. Son unique carte était raccordée au vSwitch de construction `Private`.

| Contrôle ciblé | Résultat |
|---|---|
| WDK `D:\Program Files\Windows Kits\10` | `DriverRecommendedRules.ruleset`, `WindowsPrefast.dll` et `drivers.dll` présents. Code Analysis a déjà été exécuté sur une autre révision ; voir les preuves [antérieures](../phase10c-code-analysis-b854fa0/README.md). |
| SDV | Aucun `sdv.exe` trouvé dans cet arbre WDK ; la [cible MSBuild](../phase10c-sdv-f3945b9/README.md) n'exécute aucune règle et ne fait qu'avertir. |
| CodeQL | `codeql.exe` absent du PATH de la session ; une installation dans un autre emplacement n'a pas été exclue. |
| HLK | Aucun des trois chemins `Hardware Lab Kit` vérifiés sous `C:\Program Files (x86)\Windows Kits\10`, `C:\Program Files\Windows Kits\10` et `D:\Program Files\Windows Kits\10` n'existe. Aucun service dont le nom contient `hlk`, `hck` ou `wtt`, ou dont le nom affiché contient `Hardware Lab Kit` ou `Windows Test Technology`, n'a été retourné. Ce relevé ciblé ne prouve pas l'absence d'une installation ou d'un contrôleur ailleurs ; aucun contrôleur ni client HLK utilisable n'a été identifié. |

Microsoft décrit le [contrôleur et Studio](https://learn.microsoft.com/en-us/windows-hardware/test/hlk/getstarted/step-1-install-controller-and-studio-on-the-test-server) et les [systèmes clients de test](https://learn.microsoft.com/en-us/windows-hardware/test/hlk/getstarted/step-2--install-client-on-the-test-system-s-) comme composants distincts d'un environnement dédié ; les versions et tests applicables à chaque cible restent à déterminer. Le test des transitions NDIS, de Pause et de RX exige des pilotes et systèmes de test autorisés ; il n'a pas été exécuté par cet inventaire. Aucun service, VM, pilote ou protection n'a été modifié.
