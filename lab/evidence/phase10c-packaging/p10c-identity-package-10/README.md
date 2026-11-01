# Catalogue du build avec identité PnP — LAB_ONLY, non signé

Le SYS Release exact du [build WDK](../../phase10c-wdk/p10c-identity-10/README.md), SHA-256 `C76B515D0BD3EB28717D66877D6E63772D136236B87887862D045CB049B2B400`, et son INF candidat ont été assemblés dans la VM de construction. Inf2Cat EWDK 26100 `/nocat` puis la génération pour `10_GE_X64,Server2025_X64` retournent 0, sans erreur ni avertissement.

Le CAT de 1 245 octets vaut SHA-256 `F9A1F7A4AA818C59CAD88EAA85CF70446B1710D244FE9A2E857D400D6EB61925`. CAT et SYS sont `NotSigned` ; `summary.json` conserve les sorties et empreintes des trois fichiers. Aucun binaire n'a été exporté, signé, installé ou chargé. Une modification future du SYS ou de l'INF rend ce CAT périmé ; il ne démontre ni chargement sous Secure Boot/HVCI ni qualification Windows Server 2025.
