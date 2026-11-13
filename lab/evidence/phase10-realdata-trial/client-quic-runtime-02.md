# Phase 10 — diagnostic indépendant du runtime QUIC client

Contrôle local du 2 novembre 2026, 21:49–21:55 UTC. Branche `lab/p10-client-quic-runtime-02`, créée exactement depuis `511d0624c886e3abfe4740174adfc4bdd02dc7fd`. Worktree : `%LOCALAPPDATA%\KermariaVPN\BuildRuns\p10-client-quic-runtime-02\source`. `AGENTS.md`, le backlog et `docs/REPRISE_AGENT_PHASE10.md` ont été lus. Les indications historiques de reprise ne remplacent pas les observations nouvelles.

## Conclusion et niveau de preuve

**Défaut de publication prouvé localement : `msquic.dll` est complètement omise du paquet fichier unique.** Ce n'est pas une erreur CRL, de nom TLS, de certificat client ou de serveur Rust : dans `QuicTransportLab.ConnectCoreAsync`, le refus `QuicConnection.IsSupported == false` précède `QuicConnection.ConnectAsync`. Le client lit néanmoins ses certificats et construit les options avant ce refus ; ne pas prétendre qu'aucun certificat n'a été lu lors des échecs A/B.

L'administrateur rapporte A/B sous Windows 11 build 26200, `IsSupported=false` et aucune DLL dans System32 ou `%TEMP%\.net`. Ces faits n'ont pas été vérifiés par cet agent dans les VM. La build annoncée satisfait le minimum Windows documenté ; il reste à vérifier le contenu du dossier de l'EXE et les capacités réelles du processus. **La correction du chargement dans A/B et le handshake inter-VM restent NON TESTÉS ici.** Le fonctionnement serveur/CRL est rapporté par l'administrateur, sans nouvelle validation de cet agent.

## Preuves locales sur le paquet historique

EXE existant inspecté en lecture seule : `%LOCALAPPDATA%\KermariaVPN\BuildRuns\p10-client-harness-win-x64-0cd203f\Phase10Client.exe`.

| Élément | Observation |
| --- | --- |
| Taille EXE | 73 660 137 octets |
| SHA-256 EXE | `9400CB58D58733A115F48FA52293186DDF413F9BBEE305A8ACBFB486D72C0398` |
| Manifest du bundle, lu avec Python/struct | Format 6.0, 175 entrées, identifiant `Wf3xxA6n5geV` |
| Runtime embarqué | `Microsoft.NETCore.App` `10.0.14`, TFM `net10.0` |
| `System.Net.Quic.dll` dans le bundle | 358 184 octets, SHA-256 `AE641F56BCAD5C06551F90B855D7A61C9BD401D0C0A9985CCD662DA860C3D5BB` |
| Comparaison avec le pack local .NET 10.0.14 | Même SHA-256 de `System.Net.Quic.dll` |
| `msquic.dll` | Aucune entrée dans le bundle ; aucun fichier à côté de cet EXE local |

Le pack local `%USERPROFILE%\.nuget\packages\microsoft.netcore.app.runtime.win-x64\10.0.14\data\RuntimeList.xml`, ligne 188, contient :

```xml
<File Type="Native" Path="runtimes/win-x64/native/msquic.dll" FileVersion="2.5.11.0" DropFromSingleFile="true" />
```

Le SDK local `10.0.403`, `Microsoft.NET.Publish.targets`, lignes 627–630, retire les actifs `DropFromSingleFile=true` lors de la publication fichier unique. Ce mécanisme supprime l'actif de la publication entière : `IncludeNativeLibrariesForSelfExtract=true` ne réintroduit pas un actif supprimé. L'absence dans le cache d'extraction est donc attendue. L'absence de MsQuic dans System32 n'est pas une anomalie : le runtime .NET Windows fournit normalement sa propre DLL.

DLL du pack résolu, identique à celle signalée dans le `bin/Release/net10.0-windows/win-x64` local : **537 400 octets**, version de fichier `2.5.11.159415436`, SHA-256 **`7B32A336B638570BFF7B2F4782EBDC05B8C70FAC76FDB412F3E8A3C181C32A61`**. `Get-AuthenticodeSignature` local : **Valid**, signataire `Microsoft Corporation`. Aucun téléchargement de DLL ni installation de runtime supplémentaire.

## Reproduction et test ciblé exécutés

Sur le poste local Windows `10.0.26300.0`, x64, .NET `10.0.14`, IPv6 disponible : un petit probe externe au dépôt utilise `QuicConnection.IsSupported` avec un `EventListener` activé avant la première lecture, sans connexion ni certificat.

| Publication / contrôle | Résultat |
| --- | --- |
| Probe avec les options historiques fichier unique/extraction native | Code 2, `IsSupported=False`, `Unable to load MsQuic library version '2'.` |
| Même probe autonome publié en dossier | Code 0, `IsSupported=True`, MsQuic `2.5.11.159415436` chargée dans ce dossier |
| Client corrigé, EXE + DLL à côté | `--check-quic` code 0, `quic_disponible=True`, version MsQuic ci-dessus |
| Client corrigé, copie du seul EXE dans un autre dossier neuf | Code 2, `quic_disponible=False`, même erreur de chargement |
| Client corrigé publié, `--self-test` | Code 0 ; validation CLI, trame et drainage simulé |

Commande de validation exécutée depuis le worktree :

```powershell
powershell.exe -NoProfile -File lab/interop/phase10-client/test-quic-publish.ps1 -OutputRoot "$env:LOCALAPPDATA\KermariaVPN\BuildRuns\p10-client-quic-runtime-02\test-publish-01"
```

Script code **0**. Il exécute `dotnet publish -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -warnaserror`, puis les trois contrôles du client décrit ci-dessus. Journal local : `%LOCALAPPDATA%\KermariaVPN\BuildRuns\p10-client-quic-runtime-02\test-publish-01.log`. Aucun handshake ni trafic de recette ; les sondages de capacités internes du runtime ne sont pas une session VPN. Les preuves compilées restent hors Git.

## Correctif limité au client synthétique

La cible `KeepMsQuicBesideExecutable`, après `ResolveRuntimePackAssets`, modifie uniquement l'actif `msquic.dll` du runtime pack déjà résolu : `DropFromSingleFile=false`, `ExcludeFromSingleFile=true`. Le paquet conserve l'EXE autonome et **une DLL app-local obligatoire**. Il ne s'agit plus d'une livraison composée du seul EXE. Une publication autonome en dossier reste une alternative valide, plus volumineuse.

Le mode explicite `--check-quic` affiche le runtime, l'OS, l'architecture, IPv6, le chemin app-local attendu et les événements d'initialisation QUIC, avant toute lecture de certificat ou appel de connexion. Son code 0 prouve uniquement la disponibilité locale. Ce mode n'existe pas dans l'EXE historique. Le transport partagé, ses contrôles TLS/mTLS/CRL et le protocole ne sont pas modifiés.

Artefacts locaux de ce test, **non livrés et non promus dans le manifeste de campagne** :

| Fichier | Taille | SHA-256 |
| --- | ---: | --- |
| `test-publish-01/published/Phase10Client.exe` | 73 664 345 | `F9646419C98E7EA6CB4CA27BBBF0BB7B5FA66F55BD8F5E715CFB7787B409229D` |
| `test-publish-01/published/msquic.dll` | 537 400 | `7B32A336B638570BFF7B2F4782EBDC05B8C70FAC76FDB412F3E8A3C181C32A61` |

## Recommandation pour l'orchestrateur

**Le test minimal utile sur la livraison actuelle est une DLL app-local signée à côté de l'EXE historique inchangé**, par la voie de dépôt autorisée que gère l'administrateur. C'est une recommandation, pas une action exécutée par cet agent. Aucune copie dans System32, aucun changement du PATH, de Schannel, d'IPv6 ou des protections Windows n'est nécessaire pour corriger l'omission du paquet. Réinstaller globalement .NET ne corrige pas le chemin absolu de chargement de cet EXE autonome.

L'ajout de la DLL préserve le hash `9400CB58…` de l'EXE, mais ajoute un second artefact au paquet : sa provenance, sa signature, son hash et les deux chemins invités doivent être tracés séparément. La republication corrigée ci-dessus produit au contraire un nouvel EXE : **ne pas substituer son hash au hash historique ni le présenter comme déjà livré**. Fermer puis relancer le processus après toute correction : `IsSupported` est initialisé et mis en cache par processus.

La campagne actuelle expire le **2026-11-02 à 23:08:06 UTC** ; retenir 23:08 UTC comme borne opérationnelle conservatrice. Ne pas lancer ni poursuivre une recette avec cette politique après l'échéance. Un nouveau paquet EXE ou une recette hors fenêtre exige une livraison et des preuves actualisées ; une nouvelle campagne utilise un nouveau RunId et les fichiers/signatures/empreintes associés. Ne pas modifier les dates ou réutiliser la signature périmée.

### Relevé invité en lecture seule, à exécuter par l'orchestrateur

Ce bloc ne transfère rien, n'exécute aucun client de recette et ne modifie aucune configuration. Remplacer uniquement le chemin par celui de la livraison réellement présente ; les empreintes attendues concernent l'EXE historique et la DLL ci-dessus.

```powershell
$clientExe = 'C:\CHEMIN_REEL_DE_LIVRAISON\Phase10Client.exe'
$clientDir = Split-Path -Parent $clientExe
$msquic = Join-Path $clientDir 'msquic.dll'
[DateTime]::UtcNow.ToString('o')
Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' |
    Select-Object ProductName, DisplayVersion, CurrentBuildNumber, UBR
Get-Item -LiteralPath $clientExe | Select-Object FullName, Length
Get-FileHash -LiteralPath $clientExe -Algorithm SHA256
if (Test-Path -LiteralPath $msquic -PathType Leaf) {
    Get-Item -LiteralPath $msquic | Select-Object FullName, Length,
        @{Name='FileVersion';Expression={$_.VersionInfo.FileVersion}}
    Get-FileHash -LiteralPath $msquic -Algorithm SHA256
    Get-AuthenticodeSignature -LiteralPath $msquic |
        Select-Object Status, @{Name='Signer';Expression={$_.SignerCertificate.Subject}}
} else { 'DLL APP-LOCAL ABSENTE' }
Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters' -Name DisabledComponents -ErrorAction SilentlyContinue
Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.3\Client' -ErrorAction SilentlyContinue
Get-Item Env:DOTNET_SYSTEM_NET_DISABLEIPV6 -ErrorAction SilentlyContinue
```

Une clé de registre absente n'est pas la preuve d'un protocole désactivé. Si le refus persiste malgré une DLL app-local identique, relever la raison d'initialisation avant d'envisager toute modification : le source .NET distingue notamment sockets dual-mode indisponibles, chargement natif, `MsQuicOpenVersion`, version MsQuic et OS trop ancien. L'état Schannel peut ensuite affecter le handshake ; il ne faut pas déduire sa cause du seul booléen. Ne pas proposer `--check-quic` à l'EXE historique qui ne connaît pas ce mode. Un éventuel test de connexion reste à conduire par l'orchestrateur avec ses autorisations et la fenêtre de politique.

## Sources primaires et limites

- [Microsoft Learn — dépendances QUIC .NET sous Windows](https://learn.microsoft.com/en-us/dotnet/fundamentals/networking/quic/quic-overview#platform-dependencies) : Windows 11/Server 2022+, DLL distribuée avec .NET.
- [Source .NET 10 — MsQuicApi](https://github.com/dotnet/runtime/blob/release/10.0/src/libraries/System.Net.Quic/src/System/Net/Quic/Internal/MsQuicApi.cs), notamment lignes 73–113 et 117–192 : garde IPv6, chemin absolu et repli sur `AppContext.BaseDirectory`, chargement et conditions de disponibilité.
- [Source SDK .NET 10 — publication](https://github.com/dotnet/sdk/blob/release/10.0.1xx/src/Tasks/Microsoft.NET.Build.Tasks/targets/Microsoft.NET.Publish.targets) : filtre `DropFromSingleFile` dans `ComputeResolvedFilesToPublishList`.
- [Microsoft Learn — publication fichier unique](https://learn.microsoft.com/en-us/dotnet/core/deploying/single-file/overview) : distinction inclusion native/extraction et actifs exclus du bundle.

Les branches de source officielles consultées sont mobiles ; la preuve du comportement exact de .NET **10.0.14 installé ici** repose sur le pack local, le hash identique de son assembly avec celui du bundle historique et les exécutions ci-dessus. Aucun build26200 ni VM n'a été inspecté par cet agent. Aucun transfert, installation, connexion distante, changement serveur/pilote, mise à jour de `docs/REPRISE_AGENT_PHASE10.md` ou `docs/ETAT_IMPLEMENTATION.md`. `main` est resté à `47346a8` avec ses trois éléments RX non suivis préservés. Aucune preuve de tunnel NDIS n'est ajoutée.
