# Validation de l'observateur de routes — 6 novembre 2026

**Compilé et testé sur Windows x64 ; observateur consultatif. Aucune session
SSTP ou qualification de route VPN positive démontrée. Dialer désactivé.**

Worktree autorisé :
`C:\Users\zhounsah\AppData\Local\KermariaVPN\BuildRuns\s12-sstp-route-observer`.
Branche vérifiée : `codex/s12-sstp-route-observer` ; HEAD initial propre et base
exacte `fb9cbbc166ebc33baf28d95baf394f2cc1d46085`.
Consignes lues : `AGENTS.md`, `backlog/LOTS_CODEX.md`,
`docs/REPRISE_AGENT_PHASE10.md`, README SSTP. Aucun fichier partagé de statut
n'a été modifié, conformément au périmètre d'écriture demandé.

Environnement observé : `Microsoft Windows 10.0.26300`, processus x64, SDK .NET
`10.0.403`, CsWin32 `0.3.367`. Aucune VM, aucun serveur RRAS/SSTP, aucune ressource
HOME.BZH interrogés. Les adresses/interfaces de l'hôte ne sont pas publiées.

## Commandes finales exécutées

Depuis la racine du worktree, après restauration et build initiaux réussis :

| Commande exacte | Résultat final |
| --- | --- |
| `dotnet build windows/client/Kermaria.Sstp.Tests/Kermaria.Sstp.Tests.csproj -c Debug --no-restore` | Code 0, bibliothèque et banc, 0 avertissement, 0 erreur. |
| `dotnet build windows/client/Kermaria.Sstp.Tests/Kermaria.Sstp.Tests.csproj -c Release --no-restore` | Code 0, bibliothèque et banc, 0 avertissement, 0 erreur. |
| `dotnet run --project windows/client/Kermaria.Sstp.Tests/Kermaria.Sstp.Tests.csproj -c Release --no-build -- --route-fixtures` | Code 0, **18 cas** réussis sur buffers fabriqués. |
| `dotnet run --project windows/client/Kermaria.Sstp.Tests/Kermaria.Sstp.Tests.csproj -c Release --no-build -- --route-native` | Code 0, **8 cas** réussis avec lectures/refus Windows réels et gardes avant appel. |
| `dotnet run --project windows/client/Kermaria.Sstp.Tests/Kermaria.Sstp.Tests.csproj -c Release --no-build -- --fixtures` | Code 0, **17 cas** RAS existants réussis. |
| `dotnet run --project windows/client/Kermaria.Sstp.Tests/Kermaria.Sstp.Tests.csproj -c Release --no-build -- --native` | Code 0, **8 cas** RAS existants réussis. |

**51 cas au total, dont 26 nouveaux.** Les premiers builds de développement ont
nécessité deux corrections de compilation : sélection de l'enum `ADDRESS_FAMILY`
dans CsWin32 et affectation booléenne du champ `BOOLEAN` dans une fixture. Les
résultats du tableau portent sur les sources finales corrigées.

## Preuves natives de routes, distinctes des fixtures

Sortie numérique exacte du dernier `--route-native` Release :

```text
TEST route-native-real-os-table-read-and-free
NATIVE ipv4_entries=75; row_bytes=104; table_offset=8; get_calls=1; free_calls=1
TEST route-native-loopback-agrees-with-dotnet-interface
NATIVE loopback_prefix_host_and_index_correlated=true
TEST route-native-real-interface-index-mismatch-refused
TEST route-native-invalid-luid-error-is-unknown
NATIVE invalid_luid_error=2
TEST route-native-real-default-interface-refused
NATIVE os_default_row_refusal=RejectedRoute; default_interface_refusal=RejectedRoute; get_calls=1; free_calls=1
TEST route-native-real-loopback-interface-refused
NATIVE loopback_interface_refusal=RejectedRoute
TEST route-native-cancel-and-invalid-request-before-os
TEST route-native-repeat-snapshot-has-balanced-lifetime
NATIVE repeated_ipv4_entries=75; get_calls=2; free_calls=2
PASS --route-native : 8 tests ; aucune connexion VPN lancée.
```

`GetIpForwardTable2(AF_INET)` et `FreeMibTable` ont réellement traversé les DLL
Windows. Les deux copies contiennent 75 lignes ; cela ne prouve pas leur identité
ni l'absence de changement externe entre les lectures. Les compteurs du wrapper
suivent les appels réellement délégués à Windows, sans remplacement de résultats.
Ils prouvent l'équilibrage des appels du banc, pas une analyse indépendante des
allocations internes du système.

Les lignes loopback bien connues `/8` et `/32` de la vraie table ont été vérifiées,
et leur index comparé à `System.Net.NetworkInformation` ; le LUID a été résolu
par `ConvertInterfaceLuidToIndex`. Aucun nom/index/LUID de machine n'est affiché.
Les tailles/offsets proviennent des types générés et sont observés sur x64 ;
aucun oracle ABI C/SDK indépendant n'a été construit.

Les refus comprennent : index volontairement différent sur un LUID réellement
observé, LUID invalide `ulong.MaxValue` (erreur native **2**, résultat `Unknown`),
interface réellement porteuse d'une route par défaut, interface de loopback,
annulation et requête nulle en identité avant lecture de table. Le banc vérifie
aussi directement le refus d'une ligne par défaut extraite de l'instantané OS ;
cette vérification de sous-ensemble ne se présente pas comme une seconde table
Windows complète. Le chemin public d'observation relit lui la table complète.

Les préfixes attendus du banc sont des sélections fabriquées `LAB_ONLY`, sans
valeur d'autorisation. Aucun profil/session SSTP ni interface de tunnel attestée
n'est utilisé. Un refus de ces interfaces ne prouve pas le transport SSTP.

## Ce que prouvent les 18 cas avec fixtures

Les tests de [`RouteTests.cs`](../Kermaria.Sstp.Tests/RouteTests.cs) fabriquent des
buffers à layout CsWin32 et un adaptateur interne de test inaccessible par
l'API publique. Leur allocation/libération utilise `NativeMemory`, **pas**
`FreeMibTable` sur de la mémoire étrangère à Windows.

- Syntaxe canonique et limites privées RFC1918, avec `/32` ; refus `/0`, public,
  loopback, link-local, CGNAT, IPv6, abréviations, hexadécimal, espaces, contrôles,
  zéros initiaux, bits hôte et longueurs invalides.
- Requête vide/nulle, couple LUID/index nul, 65 préfixes, élément nul, doublons et
  chevauchements ; copie défensive du tableau appelant et masquage des entrées.
- Correspondance exacte sans autorisation, absence de route, sous-ensemble
  incomplet et correspondance de 64 préfixes distincts.
- Refus de routes par défaut/publiques/loopback/expirées sur l'interface visée,
  route privée inattendue, un seul identifiant correspondant, index incohérent
  avant ou après snapshot, doublons même à next-hop/métrique différents.
- Chevauchements sur autre interface, y compris préfixes couvrants et plus
  spécifiques ; routes étrangères non chevauchantes conservées sans adoption.
- Décodage en ordre réseau et parcours de plusieurs lignes avec padding généré.
- Borne 4 096 acceptée ; 4 097 et `uint.MaxValue` refusés avant parcours des lignes.
- Table nulle, erreur native avec tampon retourné, échec de résolution,
  familles/ports/préfixes/identifiants invalides, annulation avant E/S et après
  allocation, exception après allocation : résultat inconnu et libération vérifiés.
- Allowlist exhaustive de **six imports** dans la bibliothèque, tous limités à
  System32 : les trois nouveaux appels IP Helper et les trois lectures RAS
  existantes. Aucun import de dial, teardown, identifiants ou mutation de route.

Ces cas démontrent la logique sur données fabriquées, y compris les succès. Ils
ne démontrent aucune correspondance positive sur des routes SSTP réelles. Les
limites de table, erreurs de DLL et courses d'index sont injectées ; aucune table
Windows excessive, DLL absente ou réindexation réelle n'a été provoquée.

## Régression RAS et absence de mutation réseau

Les suites historiques gardent leurs 17 fixtures et 8 cas natifs. Dernières
sorties natives : `defaults_error=none; entry_bytes=6724`, erreur entrée absente
`623`, erreurs de handles nuls `6` pour statut et projection. Le banc RAS crée
son PBK synthétique vide sous `Kermaria.Sstp.Tests/artifacts`, protège/modifie
l'ACL de ce seul fichier puis le supprime, selon son contrat préexistant. Aucun
PBK utilisateur/système n'est lu ou modifié. Le nouveau mode routes ne crée
aucun PBK, ne modifie aucune ACL ni configuration réseau et ne lance aucun
processus de gestion de routes. Les builds écrivent leurs artefacts ignorés.

## État réellement livré et lacunes

| Niveau | Preuve / limite |
| --- | --- |
| Compilé | .NET Windows x64 Debug/Release, CsWin32 viable ; aucun build WDK. |
| Testé sur fixtures | 18 nouveaux cas routes, succès/refus/bornes/libération ; 17 régressions RAS. |
| Testé Windows réel | Table IPv4 hôte, corrélation loopback/index/LUID, refus et appels de libération ; 8 régressions RAS. |
| Prototype consultatif | Observation d'une sélection explicite ; aucune politique d'autorisation ou preuve de propriété. |
| Non développé/non qualifié | Dialer, autorité DEV, corrélation avec session RAS/SSTP, transport/certificats, routes positives de tunnel, IPv6/DNS, trafic, annulation/démontage d'une session, exclusivité/atomicité et changements concurrents. |

Windows Server 2025, x86/ARM64 et autres compartiments ne sont pas testés.
La borne ne maîtrise pas l'allocation Windows préalable, ni la durée d'appel.
Les lectures avant/après de l'index ne garantissent pas l'absence de courses.
Les règles restrictives refusent aussi certains ensembles de routes Windows
ordinaires ; le [contrat](ROUTE_SNAPSHOT.md) décrit précisément leur portée.

WPF, API et dialer restent inchangés. Aucun accès Hyper-V RDC-07, aucune tentative
de voie alternative après le refus explicite, aucune opération HOME.BZH ou phase
10E, aucun dial ou changement de route. Les références Microsoft consultées sont
liées dans le [contrat de l'observateur](ROUTE_SNAPSHOT.md#références-microsoft-officielles-consultées).
