# Sonde mTLS 5089 — préparation

La sonde autonome combine les modes 443 existants et `management`, `management-old-client SHA256`, `management-no-client`, `management-wrong-server-pin SHA256`. Le certificat est sélectionné dans LocalMachine/My et utilisé sous LocalSystem, avec chaîne Windows et révocation en ligne, pin CA et serveur et nom TLS fixe. Le GET sur `/machine/v1/managed-adapters/channel` n'envoie ni credential ni upgrade WebSocket ; il journalise le statut reçu et la comparaison aux attentes 400 ou 403. `400` ne qualifie pas WSS.

Le contrôle du code source montre que `MachineEndpoint.Handle` authentifie le client avant `ManagedAdapterEndpoint.HandleAsync`, qui refuse une requête sans upgrade avec 400. Les états réels du service et du rattachement ne sont pas vérifiés par ce constat statique.

`dotnet publish ... -c Release -r win-x64 --self-contained true` et `Tls443Probe.exe --contract-test` ont réussi ; voir `tls5089-probe-publish.txt`, `tls5089-probe-published-contract.txt`. L'archive `lab/ssl-tls/artifacts/tls443-5089-probe-win-x64.zip` est vérifiée sur 193 fichiers ; son SHA-256 est dans `tls5089-probe-hashes.txt`. Aucun test natif de 5089 ni de certificat AD CS n'a été effectué dans ce lot. Si le certificat historique échoue à la vérification locale, aucun 403 côté serveur n'est revendiqué. Aucun commit.
