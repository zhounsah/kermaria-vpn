# Publication Windows autonome du client de recette synthétique

Révision Git du checkout au moment de la publication : `83ffd99` ; modifications locales du client absentes.

Le 2 novembre 2026, depuis `lab/p10-realdata-trial-01` après intégration de `2c8d391`, la commande `dotnet publish lab/interop/phase10-client/Phase10Client.csproj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -o <dossier-neuf> --nologo` a rendu 0. L'exécutable local hors Git est `%LOCALAPPDATA%\KermariaVPN\BuildRuns\p10-client-harness-win-x64-20261102\Phase10Client.exe`, 73 660 137 octets, SHA-256 `9E11D5E5437ADC376969D40C026722EC14E2A123D31F07DB8C088AFFC7ED299E`. Un PDB de 33 072 octets est conservé localement, sans transfert.

L'exécution de cet **exécutable exact** avec `--self-test` sur Windows local a rendu 0 : parseur CLI, refus de paramètres, forme de la trame synthétique et drainage simulé. Elle n'a ouvert aucune session QUIC, chargé aucun certificat et touché aucune VM. La publication autonome contient le runtime nécessaire au processus, mais ne prouve pas son exécution ni l'accès au magasin `LocalMachine` dans A ou B. Aucun paquet n'a été transféré ; la voie de provisionnement demeure à autoriser après le refus antérieur de `ca.der`.
