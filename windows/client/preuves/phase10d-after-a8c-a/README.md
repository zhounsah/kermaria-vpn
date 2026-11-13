# Phase 10D — sous-agent A, diagnostics du probe SCM/IPC

Base `a8c37e56e34f97c5a79ac37871fe1406151eb706`, branche `codex/p10d-after-a8c-a`. Source et tests uniquement ; **natif non exécuté**. L'autotest SCM natif a été refusé antérieurement par un contrôle de sécurité ; il n'a été ni relancé ni déplacé vers un autre canal. Aucun accès VM.

## Diagnostic

L'entrée SCM conserve l'opt-in explicite `KVPN_LAB_CONTROL_SELFTEST=LAB_ONLY`. Chaque événement `kernel_ipc_probe` est horodaté en UTC par le journal SCM existant et contient un stade fixe et `status=start`, `ok` ou `failed`. Les stades sont `config`, `device_open`, `capabilities` (KVQ1/KVC1), `identity_kvi2_kvo2`, `bind_kvb1`, `competitor_open`, `competitor_bind_denied`, `tx_without_admission_denied`, `rx_without_admission_denied` puis `complete`. `cleanup` est signalé en cas d'échec de fermeture après les autres étapes.

Un refus du second KVB1 n'est reconnu que lorsque l'IOCTL de binding lui-même renvoie `ERROR_ACCESS_DENIED`. Un refus de sa requête préalable d'identité fait échouer la sonde. Les refus TX/RX attendent aussi `ERROR_ACCESS_DENIED` ; les requêtes restent celles de la sonde initiale, constituées de 56 octets nuls : leur refus seul ne démontre pas le comportement d'une requête de données valide, ni une admission QUIC. La liaison KVB1 est un contrôle exclusif local et ne constitue pas une admission KVB2/KBR0 ni un chemin de données actif.

Les codes fixes sont `access_denied`, `io_error`, `invalid_response`, `unexpected_acceptance` et `unexpected_error` ; aucun texte d'exception, MAC, trame ou secret n'est journalisé. En échec, le service termine avec 1064. Chaque handle ouvert est fermé, même si l'autre fermeture échoue ; une erreur de fermeture après un succès invalide le résultat. Si une étape et la fermeture échouent toutes deux, l'étape initiale est conservée. Les méthodes natives et les garde-fous du pilote restent inchangés.

## Vérifications sur la machine locale

- `dotnet build windows/client/Kermaria.Agent/Kermaria.Agent.csproj -c Release` : code 0, zéro avertissement/erreur ([journal](build-agent.log)).
- `dotnet run --project windows/client/Kermaria.Client.Tests/Kermaria.Client.Tests.csproj -c Release --no-restore -- --phase10d-control-probe` : code 0 ([journal](test-probe.log)). Doubles IOCTL : ordre complet, paramètres absents ou erronés, MAC différente, génération changée, échec de chaque étape, acceptation anormale, refus d'identité du concurrent, autres erreurs IO, absence de fuite de texte injecté et fermeture des handles.
- `dotnet run --project windows/client/Kermaria.Client.Tests/Kermaria.Client.Tests.csproj -c Release --no-restore` : code 0 ([journal](test-suite.log)). Les tests du probe et du datapath utilisent des doubles ; certains autres tests de la suite concernent des pipes Windows locaux, sans SCM ni pilote NDIS.
- Première compilation de la sonde : import `System.IO` absent, code 1, corrigé. Premier test de la garde sur le refus concurrent : échec attendu qui a révélé le filtre incomplet, corrigé ; une édition intermédiaire a provoqué une erreur de portée à la compilation, corrigée et vérifiée. Une première compilation de l'agent avec `--no-restore` a échoué `NETSDK1004` (assets absents dans ce worktree neuf), [journal](build-agent-no-restore-failed.log) ; la compilation avec restauration normale a ensuite réussi.

Aucune preuve nouvelle de SCM/NDIS natif, d'indication RX, de trame Ethernet Windows ou de QUIC n'est produite par ce lot. La phase 10D reste ouverte jusqu'à validation du parcours réel par une procédure autorisée. Les anciennes preuves QUIC synthétiques ou loopback ne valident pas le chemin NDIS.
