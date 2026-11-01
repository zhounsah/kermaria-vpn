# Catalogue du contrat de données non activé — LAB_ONLY, non signé

Le SYS Release exact du [build WDK](../../phase10c-wdk/p10d-status-11/README.md), SHA-256 `8DE53F93911DED8EAEB7434016B8844E485468E4D2F2A124D861881E1946DD7B`, et son INF candidat ont été assemblés dans la VM de construction. Inf2Cat EWDK 26100 `/nocat` puis la génération pour `10_GE_X64,Server2025_X64` retournent 0, sans erreur ni avertissement.

Le CAT de 1 245 octets vaut SHA-256 `4CFD8CDE60F5B1E3F056E05C698565A550BEEE3A21F94E84630EA7DF40563E9F`. CAT et SYS sont `NotSigned` ; `summary.json` conserve les sorties et empreintes. Aucun binaire n'a été exporté, signé, installé ou chargé. Une modification future du SYS ou de l'INF rend ce CAT périmé ; il ne démontre ni chargement sous Secure Boot/HVCI ni qualification Windows Server 2025.
