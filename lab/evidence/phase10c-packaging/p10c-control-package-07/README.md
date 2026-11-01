# Paquet du contrôle NDIS — LAB_ONLY, non signé

Le [build WDK](../../phase10c-wdk/p10c-control-07/README.md) des sources `f590a0b6b0d0b13bd7ae95374d8b3238e082fa54` a fourni le SYS Release exact, SHA-256 `593F74250EAF28060A47D5E8957F3F332C2B011838C076065EE7D18742304EC2`. Dans la VM de construction déjà démarrée, Inf2Cat EWDK 26100 a assemblé ce SYS et l'INF candidat du même build. `/nocat` puis la génération pour `10_GE_X64,Server2025_X64` retournent 0, sans erreur ni avertissement.

Le CAT de 1 245 octets vaut SHA-256 `EB7FB12F0AE43EB22D3E3572A2B648776377C57B8F61FB708996E277E325A373` et `Get-AuthenticodeSignature` indique `NotSigned` ; le SYS est aussi `NotSigned`. [summary.json](summary.json) conserve les sorties et les empreintes des trois fichiers. Aucun binaire n'a été exporté, signé, installé ou chargé.

Ce CAT est cohérent avec ce SYS et les identifiants d'OS demandés. Il ne prouve ni l'acceptation sous Secure Boot/HVCI, ni HLK/Windows Server 2025, ni la sécurité du contrôle en exécution, ni un échange Ethernet Windows. Toute modification future du SYS ou de l'INF rend ce catalogue périmé.
