# Phase 10 — republication locale du client synthétique, 2 novembre 2026

Branche `lab/p10-realdata-trial-01`, HEAD au lancement `0cd203f7d349c21c9ed9275484c3136b00df594d`, arbre propre. La republication était nécessaire après le changement des sources partagées du service client (`0cd203f`).

Commande exécutée sur RDC-07 depuis la branche expérimentale :

```powershell
$out = Join-Path $env:LOCALAPPDATA 'KermariaVPN\BuildRuns\p10-client-harness-win-x64-0cd203f'
dotnet publish lab/interop/phase10-client/Phase10Client.csproj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -o $out
& (Join-Path $out 'Phase10Client.exe') --self-test
```

`dotnet publish` : code 0. Exécution de **l'EXE publié** `--self-test` : code 0, message `OK tests locaux : validation CLI, trame et drainage bidirectionnel simulé ; aucune connexion ni lecture de certificat.` Fichier `Phase10Client.exe` : 73 660 137 octets ; SHA-256 `9400CB58D58733A115F48FA52293186DDF413F9BBEE305A8ACBFB486D72C0398`. Source partagée `SessionOrchestratorLab.cs` : SHA-256 `B9E2B28578EF9F545FD14ED2152582D6D2C4C39B9A7C41805843FFC007E8CFD3` ; `ndis_skeleton.c` : `EE93B46BBBE7B44E2222C5A86ACF3B1F5FAC09EBAFC136A9BB4D39EDAF4D00CD`.

Ce test n'a ouvert aucune session QUIC, chargé aucun certificat ni pilote, exécuté aucun service SCM ou modifié de VM. L'EXE demeure local, sans voie de transfert approuvée. Il ne prouve ni la communication inter-VM ni le datapath NDIS.
