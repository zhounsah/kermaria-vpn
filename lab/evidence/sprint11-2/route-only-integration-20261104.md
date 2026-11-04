# Route IPv4 seule — vérifications des 4–5 novembre 2026

Base `b109aa6`, branche `lab/p10-realdata-trial-01`. Le code et les tests de cette reprise n'ont été ni publiés ni exécutés sur QUAL. Un seul changement d'hyperviseur a été effectué **après accord distinct** : checkpoint Production de QUAL. Aucun pilote, route ou DNS n'a été modifié.

| Contrôle | Résultat | Limite |
| --- | --- | --- |
| `cargo +1.88.0 test -p kvp-policy -p kvp-server --offline --locked`, avec llvm-mingw documenté dans le `PATH`, `CC=clang`, linker `clang`, `RUSTFLAGS=-C link-self-contained=yes` | Code 0 ; 7 + 4 + 11 + 2 + 1 = **25 tests réussis** | Test du droit route-only signé, pas de session VM |
| `cargo +1.88.0 fmt --all -- --check` | Code 0 après mise en forme | Format seulement |
| `dotnet build windows/client/Kermaria.Agent/Kermaria.Agent.csproj -c Release -warnaserror` | Code 0, **0 avertissement, 0 erreur** | Binaire local, service QUAL non remplacé |
| `dotnet run -c Release --project windows/client/Kermaria.Client.Tests/Kermaria.Client.Tests.csproj` | Code 0 | Doubles pour moteur/OS, aucun miniport natif |
| `./windows/client/Kermaria.Client.Tests/Test-RouteOnly-LAB.ps1` | Code 0, `PilotServiceTests PASS` | ACK et route sur doubles |
| `python lab/fixtures/sprint11-2-route-only/test_signature.py` | Code 0, signature valide, altération refusée | Fragment synthétique, certificat fictif |
| `dotnet build lab/sprint11-2-route-only/RouteSnapshot.csproj -c Release -warnaserror` | Code 0, **0 avertissement, 0 erreur** | Observateur natif en lecture seule |
| `RouteSnapshot` exécuté sur RDC-07 | Code 0, 39 lignes `GetIpForwardTable` | Ce n'est pas QUAL ; `Get-NetRoute` local comptait 75 lignes et n'a pas la même portée |
| `cargo +1.88.0 build -p kvp-server --bin kvp-server-lab --release --offline --locked` avec la même chaîne LLVM | Code 0 | Binaire local seulement |
| `dotnet publish` Release win-x64 de `Kermaria.Agent` et `Kermaria.ControlApi`, `--self-contained false -warnaserror` | Codes 0 | Paquets locaux, non transférés en VM |

Le [prévol QUAL](route-only-qual-preflight-20261104.json) vers 23 h 52 CET a rendu code 0 et relevé vingt lignes `Get-NetRoute`, zéro route par défaut, zéro forwarding, le miniport Kermaria IfIndex 12 et le SYS DATA_TRIAL au SHA-256 attendu. Les checkpoints observés datent du 3 novembre. Une interrogation privée supplémentaire à 23 h 58 CET a constaté : manifeste machine absent sur QUAL, service `KermariaVpnLabAgent` encore sur le paquet MVP, aucun listener UDP/TCP 4433 ni TCP 18080 sur le relais. Les certificats QUAL listés en lecture seule ne suffisent pas à prouver une identité VPN utilisable ; aucun certificat LAB_ONLY correspondant n'a été relevé sur le relais avec le filtre appliqué.

Le 5 novembre à 00 h 05 CET, le checkpoint ciblé `KVP-S11-2-ROUTE-ONLY-PRE-20261105` a été créé sur la seule VM QUAL après accord explicite. Son ID `be5334bc-f1ad-46c0-b697-582fdb0f57cb`, son type Production, sa chaîne disque enfant/parent et la VM Running sont vérifiés dans le [relevé hôte](route-only-qual-checkpoint-20261105.json). Le contrôle invité après création retrouve zéro route par défaut ou forwarding, le même miniport et le service Running. Aucune restauration n'a été tentée. Le certificat QUAL encore valide observé sert uniquement à la signature de code ; il ne remplace pas l'identité VPN mTLS.

**Verdict : code route-only testé localement ; GO natif IPv4 NON.** Aucune des cinq observations demandées après une connexion VPN signée n'a encore été exécutée. NRPT reste désactivé ; 10E suspendue.

Artefacts locaux non déployés, issus de cette reprise :

| Artefact | SHA-256 |
| --- | --- |
| `target/release/kvp-server-lab.exe` | `5E3FBA039756445CDE4B126D3076E0FE7E6486C7C9767487F8E66D40F98C8196` |
| `BuildRuns/sprint11-2-route-only-publish/agent/Kermaria.Agent.exe` | `035640739D274D718E7A5BD44D69858C3A0FB87D81B9B4A87571CF70075ABCBE` |
| `BuildRuns/sprint11-2-route-only-publish/agent/Kermaria.Agent.dll` | `7B100E40C9CEEF556DC3B3F0DDD5465307FF8E131123E853A732DCBC4F4A4E0D` |
| `BuildRuns/sprint11-2-route-only-publish/api/Kermaria.ControlApi.dll` | `2952972828E692973B65B658D0AF80F0C7EBD4152727EEF849E020665ACA0BCD` |

Un essai local du comparateur `Compare-RouteSnapshots.ps1` avec trois fichiers temporaires synthétiques a été **rejeté par le contrôle automatique avant création du processus** (`blocked by policy`). Il n'a pas été retenté par une autre voie. Le comparateur a fait l'objet d'une revue statique mais son exécution reste non vérifiée ; il ne doit pas servir seul à prononcer le GO.
