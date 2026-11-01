# Catalogue du modèle de bail non activé — LAB_ONLY, non signé

Le SYS Release exact du [build WDK](../../phase10c-wdk/p10d-lease-12/README.md), SHA-256 `1405E0B20504DA6E886C241F20095F8F9124D2186F6F17F361FFEA3C84394936`, et son INF candidat ont été assemblés dans la VM de construction. Inf2Cat EWDK 26100 `/nocat` puis la génération pour `10_GE_X64,Server2025_X64` retournent 0, sans erreur ni avertissement.

Le CAT de 1 245 octets vaut SHA-256 `F230E4D3936F6AE7EE6F97F105CB04E44F3AE0E6790AA2CF0370AC3C80658E35`. CAT et SYS sont `NotSigned` ; `summary.json` conserve sorties et empreintes. Aucun binaire n'a été exporté, signé, installé ou chargé. Une modification future du SYS ou de l'INF rend ce CAT périmé ; il ne démontre ni chargement sous Secure Boot/HVCI ni qualification Windows Server 2025.
