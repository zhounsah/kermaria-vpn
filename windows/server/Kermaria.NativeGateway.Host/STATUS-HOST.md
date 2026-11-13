# STATUS HOST — code livré pour intégration parent

**Build Release PASS, zéro erreur/avertissement ; 54 assertions ciblées PASS.** Projet Windows net10 `Kermaria.NativeGateway.Host`, service SCM `KermariaVpnNativeGateway`. Aucun lancement de service, publication/installation RDC, chargement SDK/pilote, nouveau test guest ou mutation SRV25 exécuté par ce lot. La preuve WFP guest précédente reste distincte de ces tests Host.

## Entrées et ordre de démarrage

1. Parent fournit runtime JSON UTF-8 sans BOM, StateRoot privé SYSTEM/Administrateurs, UUID SMBIOS serveur épinglé. RemoteAccess doit être **Stopped**.
2. Sous **SYSTEM**, seule opération autorisée hors SCM :

```powershell
& "$app\Kermaria.NativeGateway.Host.exe" --prepare-baseline --config $runtimeConfig
if ($LASTEXITCODE -ne 0) { throw 'Baseline non préparée : ne pas démarrer RRAS' }
```

Cette commande verrouille l'état, initialise/reprend le ledger, crée/relit les deny persistants et sauvegarde le reçu. Elle n'instancie aucun fournisseur transport, ne crée aucun SAM et ne charge aucun SDK/pilote WireGuard. Si MPR échoue, seul 1062 est admis, avec SCM Stopped ET zéro interface PPP23 Up observée indépendamment. Les autres erreurs ne prouvent jamais l'absence.

3. Parent applique les rôles/pools/crypto OWNED, puis démarre RemoteAccess. NAT existant emprunté, jamais créé/supprimé ici.
4. Parent fournit les fichiers d'autorité privés décrits dans README-HOST.md, puis enregistre/démarre le service sous LocalSystem avec image :

```text
"<app>\Kermaria.NativeGateway.Host.exe" --config "<runtimeConfig>"
```

5. `Start-Service KermariaVpnNativeGateway` seulement après préparation réussie et rôle configuré. Le mode service refuse une baseline absente : pas de création tardive après démarrage RRAS. Il recharge le reçu exact, inspecte sans purge/adoption et exige les faits natifs avant `Success=true, State="ready"`.

## Code réellement branché

- Pipe local ACL SYSTEM/Admins, Network/Anonymous refusés ; mutations uniquement SYSTEM, admin local lecture status seulement ; frame UInt32 little-endian + JSON strict, doublons y compris casse refusés, maximum131072, timeout20s. DTO Shared inchangés.
- Ledger 64-bit, epoch durable, ancre/hash et écritures Flush(true)+MoveFileEx WRITE_THROUGH ; intentions avant effets, tombstones non évincés, idempotence RequestId+digest contexte. Réponses protégées DPAPI LocalMachine ; secrets fournisseur uniquement dans reply, copies effacées après sérialisation. Status en lecture ne grossit pas le journal et ne rejoue jamais un ancien ready.
- Baseline persistante IPv4 pour sous-blocs natifs disjoints hors legacy/30, plus deny IPv6 aux couches paquet entrant/sortant seulement IF_TYPE_PPP23 (ni Wintun53 ni physique). Reprise via reçu privé exact, aucun reset/purge aveugle. Si intention/reçu ou ancre/journal partiels, ou bail non clos sans récupération, refus explicite.
- Bootstrap uniquement passerelle native TCP5093, TTL≤55s renouvelé dans stage uniquement après liaison crypto authentifiée ; stage115s maximum. Confirm/Renew actifs60s maximum. Source HTTP native + LocalPeer + tuple mTLS/SID/machine/protocole/politique restent identiques ; preuves LUID/GUID/peer/session recontrôlées. Aucun LAN avant confirm.
- `WindowsHostTransport` branche `WireGuardSinglePeerBackend` et `RrasTransportFacade` concrets : SDK kernel keygen, MPR, SAM technique L2TP, SA IPsec/certificats, source physique et machine IKE autoritative. Aucun wg.exe ni mot de passe AD.
- **GLOBAL One native lease**, tous protocoles confondus ; refus `native-capacity-one-lease`. Gate exclusif Carson acquis avant transport, preuve de rôle privée, ports natifs relus ; seul protocole choisi1port, autres0 ; WG implique RAS0. Reçu de rôle durable. À fermeture : permissions, transport, libération exacte du rôle à0 ; baseline conservée.
- Monitor baseline, permissions effectives, contexte/échéance monotone, NAT emprunté, interface et crypto. Les erreurs d'état ferment les gates ; arrêt tente tous nettoyages même si une écriture/fermeture échoue.

## Préconditions explicites côté parent

Fichiers sous StateRoot : `native-rras-role-owner.json`, `l2tp-native-port-policy.json`, `ike-machine-principals.json`. Schémas et DTOs publics dans HostAuthorityFiles.cs ; valeurs issues du déploiement/registre d'enrôlement/AD et de l'inventaire MPR approuvés, jamais d'une requête cliente. Le nom machine IKE ne figure pas dans le DTO frozen et n'est donc pas deviné. ToolPath/ToolSha256 peuvent être tous deux vides.

## Validation et limites

`dotnet build windows/server/Kermaria.NativeGateway.Host/Kermaria.NativeGateway.Host.csproj -c Release` ; `dotnet run --project windows/server/Kermaria.NativeGateway.Host/Tests/Host.Tests.csproj -c Release` → 54 assertions. Logs `Tests/evidence/host-build.txt` et `host-tests.txt`.

Tests Host : transports/WFP injectés et DPAPI Windows réel ; pas preuve SCM/native intégrée. Les nouvelles branches de reprise Host, guard IPv6 et exclusivité des ports sont compilées, pas qualifiées par nouveau guest. Native C/SDK compiler absent : types IP Helper générés par CsWin32 SDK, pas revendication de preuve C. Capacité du ledger bornée à65536 intentions/tombstones et32Mio, refus sans éviction/remise à zéro. Une suspension de processus vivant n'est pas équivalente au crash validé WFP.

Fichiers non commités ; seuls nouveaux fichiers Host modifiés pour cette mission. Aucun blocage de compilation restant. Le GO fonctionnel de déploiement reste au parent après les préconditions et son essai pilote.
