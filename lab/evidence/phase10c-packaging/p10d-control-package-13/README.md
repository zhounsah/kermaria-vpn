# Catalogue du contrôle de bail — LAB_ONLY, non signé

Le SYS Release exact du [build WDK](../../phase10c-wdk/p10d-control-13/README.md), SHA-256 `9514040A454F633631DC7B7805759BEA673FE2ECFFBB7C4CB1FF456B6131D5A5`, et son INF candidat ont été assemblés dans la VM de construction. Inf2Cat EWDK 26100 `/nocat` puis la génération pour `10_GE_X64,Server2025_X64` retournent 0, sans erreur ni avertissement.

Le CAT de 1 245 octets vaut SHA-256 `8728E18FA76CD975D930F9179B1C543ED4192E9C063BC86E8DA2F1DFACD9070D`. CAT et SYS sont `NotSigned` ; `summary.json` conserve sorties et empreintes. Aucun binaire n'a été exporté, signé, soumis, installé ou chargé. Une modification future du SYS ou de l'INF rend ce CAT périmé ; il ne démontre ni chargement sous Secure Boot/HVCI ni qualification Windows Server 2025.
