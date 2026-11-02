# Validation locale du client synthétique — LAB_ONLY

Relecture et essais sur la branche `lab/p10-agent-c-client`, base `54970d3`. Les neuf fichiers agent liés au projet étaient identiques à ceux du commit intégré `7f83b72` au moment du contrôle. Le dossier `lab/interop/phase10-recette` non suivi a été laissé hors de ce commit.

- `dotnet build lab/interop/phase10-client/Phase10Client.csproj -c Release --no-restore` : code 0, zéro avertissement, zéro erreur. Le DLL local généré `bin/Release/net10.0-windows/Phase10Client.dll` avait SHA-256 `DBFDADF6B2F2BC2375FD8097FF9696B94826F8FAA1569215A26EA66E68ECFCEB`. Les binaires sont ignorés par Git.
- `dotnet run --project lab/interop/phase10-client/Phase10Client.csproj -c Release --no-build -- --self-test` : code 0. Validation des arguments, des adresses explicites, des MAC, de l'identifiant de recette et de la trame ; arrêt normal et échecs TX/RX testés avec des tâches simulées, y compris échec pendant le drainage.
- Correction : l'émission et la réception sont annulées et attendues avant la libération de la session ; l'erreur initiale et une erreur de réception pendant le drainage sont propagées. La présence d'une clé associée au certificat ne démontre pas son accessibilité effective au compte ; celle-ci reste à vérifier par authentification réelle.

Ces essais n'ouvrent aucun socket, ne lisent pas de certificat, n'installent aucun pilote et n'exécutent rien dans les VM. Ils ne valident ni QUIC réel, ni CRL, ni échanges A/B, ni drainage d'un IO QUIC bloqué, ni trafic NDIS. Les autorisations et le provisionnement nécessaires aux essais inter-VM restent séparés.
