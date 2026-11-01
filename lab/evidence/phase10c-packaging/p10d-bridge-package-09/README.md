# Catalogue du pont de données non activé — LAB_ONLY, non signé

Le SYS Release exact du [build WDK](../../phase10c-wdk/p10d-bridge-09/README.md), SHA-256 `86A842C6D842495B86040207D2B1B9ED9F7010B1C165C2849E54D1D70B5262E8`, et son INF candidat ont été assemblés dans la VM de construction. Inf2Cat EWDK 26100 `/nocat` puis la génération pour `10_GE_X64,Server2025_X64` retournent 0, sans erreur ni avertissement.

Le CAT de 1 245 octets vaut SHA-256 `9642F0A211DF6ECEF5547F200A413FE70EDC130E4F9DFFA9C49C5C2D561084E4`. CAT et SYS sont `NotSigned` ; `summary.json` conserve les sorties et les empreintes. Aucun binaire n'a été exporté, signé, installé ou chargé. Toute modification future du SYS ou de l'INF rend ce CAT périmé ; il ne démontre ni chargement sous Secure Boot/HVCI ni qualification Windows Server 2025.
