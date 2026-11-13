# Corrélation diagnostique IKEv2 / identité RRAS

> Consolidation du 6 novembre sur base `81ac6bc3` : état NAP conservé et
> lecture corrélée locale bornée. Les vérifications historiques ci-dessous
> restent attachées à leur worktree. Résultats nouveaux en fin de document.

Lot indépendant 12.4, base pilote `7a178e52b1785676ea19f0990d3c1bde5ddad269`,
branche `codex/s12-rras-native-observation`. État : code compilé et fixtures
réussies ; aucune lecture native d'un serveur RRAS ni qualification de session.

## Contrat Microsoft utilisé

[`MprAdminConnectionEnumEx`](https://learn.microsoft.com/en-us/windows/win32/api/mprapi/nf-mprapi-mpradminconnectionenumex)
énumère les connexions actives d'un serveur RRAS et rend des
[`RAS_CONNECTION_EX`](https://learn.microsoft.com/en-us/windows/win32/api/mprapi/ns-mprapi-ras_connection_ex).
Le lecteur existant se limite au serveur local et à une page complète bornée.
Les bindings Microsoft.Windows.CsWin32 0.3.367 restent utilisés.

Le discriminant `PROJECTION_INFO.projectionInfoType` distingue normativement
une projection PPP d'une projection IKEv2. Sa table est vérifiable dans la
[source officielle MicrosoftDocs de PROJECTION_INFO](https://github.com/MicrosoftDocs/sdk-api/blob/docs/sdk-api-src/content/mprapi/ns-mprapi-projection_info.md).
Le bit `0x10` seul reste ambigu, car la documentation le décrit aussi pour ARAP.
La classification existante exige donc projection IKEv2, bit IKEv2, absence de
bit PPP et absence de tout bit non documenté. Toute autre combinaison reste
`Unknown`. Une
[`PPP_PROJECTION_INFO`](https://learn.microsoft.com/en-us/windows/win32/api/mprapi/ns-mprapi-ppp_projection_info)
couvre SSTP, PPTP et L2TP : cette API ne distingue pas SSTP parmi ces protocoles.
Aucun nom de port, périphérique ou interface ne remplace ce discriminant.

`RAS_CONNECTION_EX` contient également `guid`, `wszUserName` et
`wszLogonDomain`. Le GUID identifie la connexion ; pour une connexion entrante,
Microsoft limite sa validité à la durée de cette connexion active. Le module
conserve désormais ce GUID et le couple utilisateur/domaine dans le **même
objet décodé** que sa projection. Il n'effectue aucune jointure entre un
inventaire de ports et un inventaire de sessions, ni aucune réutilisation du
handle natif comme identité durable. Il ne suppose pas qu'une page entière
constitue un instantané atomique du serveur.

## Incrément livré

- `ReportedRrasProjection.SessionId` restitue le GUID de ce même enregistrement.
- `ReportedRrasProjection.Identity` contient les deux noms rapportés, sans
  concaténation, résolution AD, normalisation, substitution ou liaison à une
  organisation. L'absence d'un nom ou du domaine laisse cette identité absente.
  Les comptes sans domaine exploitable sont ainsi refusés par la corrélation.
- `RrasSessionCorrelation.Match` cherche un GUID exact dans une page complète
  validée, puis compare les deux noms avec `StringComparison.Ordinal`. Une
  différence de casse, d'espace ou d'alias exige un autre mécanisme indépendant
  de résolution d'identité ; elle est refusée ici.
- Tous les éléments sont validés, même après la découverte d'une correspondance.
  GUID vide/dupliqué, incohérence entre protocole et valeurs brutes, identité
  mal formée, collection changeante/incomplète, erreur ou résultat excessif
  rendent la corrélation `Unavailable`.
- PPP ou preuve insuffisante produit `UnknownProtocol`. Les bits documentés
  dormant/quarantaine, ainsi que `rasQuarState` quarantaine/probation, produisent
  `DormantOrQuarantined` pour IKEv2. Leur absence
  ne prouve pas que la session est utilisable ; les routes et
  le trafic ne sont pas évalués ici.
- `Ikev2Reported` signifie uniquement que le tuple demandé et la projection
  IKEv2 concordent dans les données fournies. Il ne signifie jamais
  `Connected`, `Active`, admission ou autorisation de trafic.
- Le texte de diagnostic automatique de `RrasReportedIdentity` masque les noms.
  Les propriétés restent consultables explicitement par l'appelant autorisé ;
  aucune persistance ou journalisation de ces propriétés n'est ajoutée.

Le lecteur natif peut donc fournir une observation de protocole et une
corrélation vers **l'identité rapportée par RRAS**. Il n'apporte aucune preuve
cryptographique que cette identité correspond au certificat client, à son SID,
à un principal Kermaria, à une organisation ou à une politique signée.
`IKEV2_PROJECTION_INFO.dwAuthenticationProtocol`, même disponible, ne fournit
pas à lui seul l'empreinte du certificat client et sa liaison à ce principal.
Aucun pont vers `RrasAdapter.Evaluate` ou `RrasObservation` n'est ajouté.

L'appelant de `Match` doit garantir la provenance de la page et sa fraîcheur.
La fonction peut recevoir une fixture fabriquée : elle ne l'atteste pas et son
résultat ne constitue pas un jeton d'admission. Un futur contrôleur doit relire
RRAS pour chaque décision et invalider toute corrélation après disparition,
reconnexion ou changement d'identité. Un GUID n'est pas globalement persistant
entre serveurs ou redémarrages.

## Vérifications du 6 novembre 2026

Depuis le worktree `s12-rras-native-observation`, Windows x64, SDK .NET
`10.0.403` :

```powershell
dotnet build windows/server/Kermaria.Rras/Tests/Kermaria.Rras.SnapshotTests.csproj -c Release
dotnet run --project windows/server/Kermaria.Rras/Tests/Kermaria.Rras.SnapshotTests.csproj -c Release --no-build
dotnet run --project windows/server/Kermaria.Rras.Tests/Kermaria.Rras.Tests.csproj -c Release
git diff --check
```

Résultats attendus et observés : code 0 pour chaque commande. Compilation
Release : zéro avertissement, zéro erreur. Sorties des tests :

```text
RRAS snapshot: changing source, inconsistent counts and protocol ambiguity passed with doubles.
RRAS correlation: 56 fixture checks passed; no native RRAS read, certificate proof or admission.
RRAS doubles: 52 checks passed; no native session or provisioning tested.
RRAS session doubles: 4 grouped checks passed; ambiguous protocol and certificate refused.
RRAS native structure fixtures: x86/x64 and malformed snapshots passed; no live RRAS read.
```

Les 56 nouveaux contrôles sont des fixtures de structures générées et des
doubles de collections. Les fixtures x86/x64 existantes ne constituent pas
une exécution native RRAS x86/x64. Aucun test n'appelle le lecteur RRAS contre
un serveur réel. Aucun service, session, profil, certificat, VM, route, ACL ou
paramètre d'hôte n'a été créé ou modifié. Aucun accès HOME.BZH, aucune tentative
Hyper-V ou CA ; phase 10E suspendue. Qualification native IKEv2/SSTP : **non
acquise**.

## Consolidation 12.4 — état NAP et lecture corrélée, base `81ac6bc3`

L'ancien décodeur ne conservait pas `RAS_CONNECTION_EX.rasQuarState`. Sans le
bit `0x08`, la corrélation pouvait rendre `Ikev2Reported` malgré un état NAP
quarantaine ou probation. Le champ est désormais extrait du **même** objet
natif que GUID, utilisateur/domaine et projection. `RawQuarantineState` est
nullable : une page ancienne ou fabriquée sans ce champ est refusée, sans
repli implicite vers `NORMAL=0`. Une valeur hors 0–3 invalide toute la page.

La corrélation écarte `QUARANTINE=1` et `PROBATION=2` même sans drapeau, et
rend `QuarantineStateUnknown` pour `NOT_CAPABLE=3`. Microsoft décrit ce
dernier état comme inconnu dans [RAS_QUARANTINE_STATE](https://learn.microsoft.com/en-us/windows/win32/api/mprapi/ne-mprapi-ras_quarantine_state).
Le bit dormant et le bit quarantaine restent bloquants même avec état NAP
normal. Aucun état ne démontre un accès de données ou une identité Kermaria.

`WindowsRrasSessionCorrelator.ReadAndMatch` joint le lecteur natif local
`WindowsRrasProjectionReader` à la corrélation diagnostique. La construction
publique n'accepte ni lecteur injecté, ni nom de serveur distant. Il copie
chaque page une seule fois avant validation, puis, après une première
correspondance positive, relit et revalide une seconde page complète.
Le GUID, l'identité, la projection, les flags et l'état NAP de la cible
doivent rester identiques. Une cible disparue, une erreur, une page incohérente,
un état dégradé ou une modification observable refuse le résultat positif.

La durée monotone totale des deux captures doit être strictement inférieure
au budget explicite (1 ms–5 s). Un dépassement ou une régression d'horloge
rend `ReadDeadline`. Les appels synchrones `MprAdmin*` ne sont pas interrompus :
un résultat tardif est refusé **après leur retour**. Ces captures détectent
des changements observés ; elles ne garantissent ni atomicité, ni absence
d'ABA, ni validité après retour. Une même lecture ne doit pas être mémorisée
comme autorisation. `AdmissionEnabled=false` pour tous les résultats.

Le chemin n'appelle aucun provisioning, suppression de quarantaine, changement
de service, route, ACL, certificat ou paramètre RRAS. Aucun pont vers
`RrasAdapter.Evaluate`, moteur, API ou `Connected` n'est ajouté.

Vérifications exécutées dans `codex/windows-sstp-rras-20261106`, SDK .NET
`10.0.403`, Release :

| Vérification | Résultat observé | Limite |
| --- | --- | --- |
| `dotnet run --project windows/server/Kermaria.Rras/Tests/Kermaria.Rras.SnapshotTests.csproj -c Release -p:PlatformTarget=x64` | Code 0 ; banc snapshot, **64 contrôles de corrélation**, **26 contrôles du nouveau lecteur** | Structures fabriquées, horloge et lecteurs doubles |
| `dotnet run --project windows/server/Kermaria.Rras.Tests/Kermaria.Rras.Tests.csproj -c Release` | Code 0 ; **52 contrôles**, **4 groupes** et fixtures de structures x86/x64 | Option `--local-scm` non utilisée ; aucun RRAS réel |
| `dotnet build windows/server/Kermaria.Rras/Kermaria.Rras.csproj -c Release -p:PlatformTarget=x86 --no-restore` | Code 0, zéro avertissement/erreur | Compilation x86, aucune exécution x86 ou qualification ABI native |
| Builds Release x64 du banc et du module | Code 0, zéro avertissement/erreur | Compilation locale uniquement |

Les cas nouveaux couvrent état NAP natif fabriqué 0/1/2/3, état manquant ou
inconnu même après la cible, deux captures concordantes, disparition, identité
modifiée, PPP, flags modifiés, quarantaine/probation, pages incomplètes ou
dupliquées, échec du lecteur, budget atteint après la première ou seconde
capture et horloge régressive. Une collection changeant à la deuxième
énumération est copiée exactement une fois par capture.

**Aucune lecture RRAS native n'a été effectuée dans cette passe**, aucun
préflight VM n'a été ouvert et aucun serveur n'a été modifié. Le constructeur
natif est compilé, son comportement contre une session RRAS active reste à
qualifier dans une VM DEV entièrement préflightée. Identité/certificat,
organisation, politique signée courante, révocation et application L3 restent
externes et non prouvés. **IKEv2/SSTP natifs et produit NO-GO ; 10E suspendue.**
