# Catalogue du candidat 10C — LAB_ONLY, non signé

Le script `windows/driver/package/invoke-inf2cat-memory-lab.ps1` a assemblé dans la VM de construction déjà démarrée l'INF et le SYS Release du [même build](../../phase10c-wdk/p10c-auth-03/README.md), sources `989e3191445ebaf8d33f51ea41502a6af421e825`. L'empreinte du SYS a été relue avant copie : `5DD14FFF6E4663DB4BF3826928F119199E42BE6EE5DD4B1D680572DC117FD1B7`.

Inf2Cat EWDK 26100, `/os:10_GE_X64,Server2025_X64`, a réussi `/nocat` puis la génération du CAT, codes 0, `Errors: None`, `Warnings: None`. Le CAT de 1 245 octets a pour SHA-256 `E63069013AD0326614454E8899BB268EF45F06241B4C15DCE2F5DF3260D3CC74` et `Get-AuthenticodeSignature` indique `NotSigned`. Le SYS est aussi `NotSigned`. [summary.json](summary.json) conserve les commandes implicites du script, les sorties et les empreintes des trois fichiers. Aucun fichier du paquet n'a été exporté de la VM, aucun pilote installé ou chargé.

Le CAT démontre la génération du catalogue pour les identifiants d'OS demandés. Il ne démontre ni signature Microsoft, ni acceptation par Secure Boot/HVCI, ni qualification HLK/Server 2025, ni fonctionnement de l'adaptateur. Tout changement ultérieur du SYS ou de l'INF impose une nouvelle génération.
