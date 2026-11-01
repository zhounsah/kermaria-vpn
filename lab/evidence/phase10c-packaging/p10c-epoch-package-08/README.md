# Catalogue du build avec époque CNG — LAB_ONLY, non signé

Le SYS Release exact du [build WDK](../../phase10c-wdk/p10c-epoch-08/README.md), SHA-256 `6E212180472A3EE09491D9B9E7DBDBF6ABCA9555629753B30662CC375E9D7232`, et son INF candidat ont été assemblés dans la VM de construction. Inf2Cat EWDK 26100 `/nocat` puis la génération pour `10_GE_X64,Server2025_X64` retournent 0, sans erreur ni avertissement.

Le CAT de 1 245 octets vaut SHA-256 `1F27E5187C15D762C87F985673A82092D1AF5F14EC694B195692C47DC479CE10`. CAT et SYS sont `NotSigned` ; `summary.json` conserve les sorties et les empreintes des trois fichiers. Aucun binaire n'a été exporté, signé, installé ou chargé. Toute modification future du SYS ou de l'INF rend ce CAT périmé ; il ne démontre ni chargement sous Secure Boot/HVCI ni qualification Server 2025.
