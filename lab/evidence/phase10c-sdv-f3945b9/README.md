# Essai SDV et état de signature — `f3945b9` — LAB_ONLY

Le 1er novembre 2026 à 04:14 CET, l'EWDK `26100.6584` de la VM de construction déjà démarrée `KVP-WDK-BUILD-LAB`, UUID `e44d8b9f-0649-47e4-be63-065f9a761631`, a été inspecté. Aucun `sdv.exe` n'est présent dans le PATH ni dans l'arbre `D:\Program Files\Windows Kits\10` ; une cible `WindowsDriver.Sdv.targets` est présente et son contenu ne lance aucune analyse : elle émet uniquement l'avertissement ci-dessous.

Après initialisation de SetupBuildEnv et SetupVSEnv, la commande MSBuild `/t:sdv /p:Configuration=Release /p:Platform=x64 /nologo /v:minimal` a visé le projet du [build `p10d-frame-bounds-16`](../phase10c-wdk/p10d-frame-bounds-16/summary.json), source `f3945b9cba95d3b0605a2039c9634f6a072e0c60`. Sortie exacte, code de retour **0** :

```text
D:\Program Files\Windows Kits\10\build\10.0.26100.0\windowsdriver.Sdv.targets(19,9): warning : Static Driver Verifier (SDV) is no longer included in the Windows Driver Kit and is no longer compatible with VS2022 and later.  To use SDV, install an older version of the EWDK. [C:\LAB_ONLY\wdk-p10d-frame-bounds-16\source\windows\driver\KermariaVpnLab.vcxproj]
```

Le code 0 signifie seulement que cette cible d'avertissement s'est terminée : **aucune règle SDV n'a été exécutée**, aucun résultat SDV ni DVL obtenu. Microsoft confirme que [SDV n'est pas inclus dans l'EWDK 24H2](https://learn.microsoft.com/en-us/windows-hardware/drivers/devtest/using-static-driver-verifier-to-find-defects-in-drivers). Code Analysis n'a pas été répété et CodeQL n'a pas été exécuté dans cet essai.

Dans le même relevé, `Get-AuthenticodeSignature` a renvoyé `NotSigned` pour le SYS Release, SHA-256 `9C2B72F75855F040F284C245D981A30DAB522FEFBC3CDDB6B86A3977151E599A`, et pour le CAT, SHA-256 `EE5C97AF984BED623D1875EDACEEEAC37206BB4A1E5B89C113B2F447109F85DF`. Ces statuts portent sur ces fichiers précis ; le contrôle du SYS seul ne prouve pas son appartenance à un catalogue signé. Aucun pilote n'a été signé, soumis, installé ou chargé.

Sur le poste, la lecture des magasins personnels `CurrentUser` et `LocalMachine` n'a trouvé aucun certificat non expiré ayant une clé privée et l'usage signature de code. Les noms et empreintes des certificats n'ont pas été affichés. Cela ne couvre ni autres comptes, ni clé matérielle, ni service de signature ou compte Partner Center : l'existence d'une identité EV utilisable reste inconnue.
