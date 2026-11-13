# Validation du cycle de vie SSTP — 6 novembre 2026

**Compilé Windows x64 ; 95 cas réussis. Cœur de cycle de vie sur fixtures,
lectures natives consultatives et refus avant dial. Aucun SSTP réel démontré.**

Worktree exclusif :
`C:\Users\zhounsah\AppData\Local\KermariaVPN\BuildRuns\s12-sstp-dial-lifecycle`.
Branche vérifiée : `codex/s12-sstp-dial-lifecycle`.
Base initiale propre : `4bf9a8bb216995994842b6455ec73cd41a336ec1`.
Environnement observé : `Microsoft Windows 10.0.26300`, processus `X64`,
SDK .NET `10.0.403`, Microsoft.Windows.CsWin32 `0.3.367`.

## Commandes et résultats finaux

Toutes les commandes ont été exécutées depuis la racine du worktree demandé.
Les résultats ci-dessous sont ceux des suites corrigées, après ajout du cycle,
de la rétention GC et actualisation des tests d'imports.

| Commande exacte | Résultat |
| --- | --- |
| `dotnet build windows/client/Kermaria.Sstp.Tests/Kermaria.Sstp.Tests.csproj -c Debug` | Code 0 ; bibliothèque et banc x64 ; 0 avertissement, 0 erreur. |
| `dotnet build windows/client/Kermaria.Sstp.Tests/Kermaria.Sstp.Tests.csproj -c Release` | Code 0 ; bibliothèque et banc x64 ; 0 avertissement, 0 erreur. |
| `dotnet run --project windows/client/Kermaria.Sstp.Tests/Kermaria.Sstp.Tests.csproj -c Release --no-build -- --fixtures` | Code 0 ; 17 cas réussis. |
| `dotnet run --project windows/client/Kermaria.Sstp.Tests/Kermaria.Sstp.Tests.csproj -c Release --no-build -- --native` | Code 0 ; 8 cas réussis. |
| `dotnet run --project windows/client/Kermaria.Sstp.Tests/Kermaria.Sstp.Tests.csproj -c Release --no-build -- --route-fixtures` | Code 0 ; 18 cas réussis. |
| `dotnet run --project windows/client/Kermaria.Sstp.Tests/Kermaria.Sstp.Tests.csproj -c Release --no-build -- --route-native` | Code 0 ; 8 cas réussis. |
| `dotnet run --project windows/client/Kermaria.Sstp.Tests/Kermaria.Sstp.Tests.csproj -c Release --no-build -- --dial-fixtures` | Code 0 ; 41 cas réussis. |
| `dotnet run --project windows/client/Kermaria.Sstp.Tests/Kermaria.Sstp.Tests.csproj -c Release --no-build -- --dial-native` | Code 0 ; 3 cas réussis. |

Total : **76 cas de fixtures et 19 cas de lectures/refus natifs**, dont certains
refus sont vérifiés avant tout appel Windows. Les nombres de tests ne sont pas
des nombres de connexions. Les noms exacts des cas sont dans
[`DialTests.cs`](../Kermaria.Sstp.Tests/DialTests.cs),
[`Program.cs`](../Kermaria.Sstp.Tests/Program.cs) et
[`RouteTests.cs`](../Kermaria.Sstp.Tests/RouteTests.cs).

Le premier passage du banc de routes a échoué sur l'ancienne allowlist limitée
aux imports consultatifs. Elle inclut désormais exactement les deux imports
de dial/teardown et `CloseHandle`, dépendance générée des types Windows.
L'assertion de provenance System32 reste active ; aucune API de credentials,
de création de profil ou de mutation de route n'est admise. Le cycle n'appelle
pas `CloseHandle`. La suite `--route-fixtures` corrigée passe ses 18 cas.

## Couverture du nouveau cœur sur fixtures

Les 41 cas utilisent une autorité, un handle et des observations fabriqués
`LAB_ONLY`. Le positif interne `QualifiedCandidate` ne prouve pas une session OS.

- Porte publique fermée et capacité native sans producteur, y compris depuis
  une autorité fixture qui déclare ses conditions satisfaites.
- Refus d'autorité absente/expirée, d'exclusivité manquante et de baseline absente.
- Annulation avant autorité, pendant acquisition, polling, vérification et
  démarrage bloqué ; collecte du handle avant cleanup ; arrêt concurrent et `Busy`.
- Callback avant retour, erreur persistante malgré callback positif ultérieur,
  état en pause fatal, statut OS distinct de la notification et de `dwError`.
- Rétention du cycle actif et du callback malgré perte de référence et GC forcé.
- Erreur initiale avec handle possédé, référence ambiguë sans hangup, succès sans
  handle, exception à effets inconnus, absence de deuxième tentative.
- PPP incomplète/IKEv2/erreur IPv4/adresse publique, EAP absent ou de mauvais
  type, multilink, handle/session/politique/interface/adresse incohérents,
  transport/baseline/IPv6-DNS non attestés.
- Routes absentes, `/0`, préfixe inattendu, doublon et chevauchement étranger.
- Modification statut/projection/callback/autorité pendant la capture ; délai de connexion.
- Hangup unique même sur exception ; succès de hangup insuffisant ; attente
  d'invalidation, erreur/délai de teardown, perte de propriété avant/après hangup,
  routes non réconciliées, conservation du bail/quarantaine, arrêt idempotent.
- Décodage du layout natif PPP sur structure fabriquée, ordre réseau, taille,
  erreur de négociation et rejet du type IKEv2. Masquage et bornes de temporisation.

## Observations réellement natives sur cet hôte

| Observation | Valeurs observées |
| --- | --- |
| Adaptateur `RasGetConnectStatusW`, handle nul | `adapter_null_status_error=6`. |
| Adaptateur `RasGetProjectionInfoEx`, handle nul | `adapter_null_projection_error=6`, aucune projection PPP acceptée. |
| Porte de `NativeRasDialAdapter.Start` avec bail fixture | Code 5, handle nul, propriété `None` ; refus avant tout appel `RasDialW`. |
| Tailles générées x64 | `ras_dial_params_bytes=2120; ras_extensions_bytes=60`. |
| PBK synthétique vide, valeurs OS par défaut | `defaults_error=none; entry_bytes=6724` ; configuration refusée. |
| Entrée absente du PBK synthétique | `missing_entry_error=623`. |
| Appels historiques directs statut/projection, handle nul | `null_status_error=6; null_projection_error=6`. |
| Table IPv4 réelle | `ipv4_entries=75; row_bytes=104; table_offset=8; get_calls=1; free_calls=1`. |
| Corrélation loopback avec interfaces .NET | `loopback_prefix_host_and_index_correlated=true`. |
| LUID invalide | `invalid_luid_error=2`, résultat conservé inconnu. |
| Routes par défaut/loopback réelles sélectionnées | `RejectedRoute`, aucune activation. |
| Deux lectures répétées | `repeated_ipv4_entries=75; get_calls=2; free_calls=2`. |

Le banc PBK crée un fichier synthétique vide sous ses artefacts, teste ses ACL,
pin et verrou de partage, puis le supprime. Il ne crée pas de profil VPN et ne
lit aucun PBK utilisateur/système. Les tests routes n'impriment aucune adresse
ou identité d'interface de l'hôte et ne modifient aucune route.

## Portée livrée et NO-GO natif

`WindowsSstpLifecycle.ConnectAsync` reste `ActivationDisabled`,
`LaunchEnabled=false`, `Connection=Unknown` pour tous les appels.
Les bindings et le code préparatoire de `RasDialW`/`RasHangUpW` sont compilés,
mais **n'ont jamais été exécutés**. Le marshaling du dial, l'authentification
EAP et le drainage des callbacks sur une vraie session ne sont pas qualifiés.
Les lectures sur handle nul ne sont pas une preuve de connectivité.

Les garanties manquantes sont détaillées dans [LIFECYCLE.md](LIFECYCLE.md) :
autorité indépendante et politique L3 signée ; provenance PBK/EAP atomique ;
identité EAP non interactive sans fallback ; exclusivité native interprocessus ;
corrélation native handle/session/PPP/interface/routes et baseline/restauration ;
transport SSTP, IPv6/DNS, suivi continu et récupération durable après crash ;
recette réelle autorisée avec PBK/EAP préexistants et rollback.

Aucune VM ou infrastructure HOME.BZH interrogée/modifiée, aucune opération
Hyper-V (refus antérieur non retenté, par aucune route), aucun usage/recréation
de la procédure CA refusée, aucune campagne phase 10E. Aucun certificat/profil
réel créé, aucun identifiant réel acquis, aucun trafic ou serveur SSTP testé.
Windows Server 2025, x86/ARM64 et le chemin positif natif restent non qualifiés.
Les documents partagés de statut de sprint ne sont pas modifiés.
