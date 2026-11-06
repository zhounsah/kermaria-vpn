# Corrélation diagnostique IKEv2 / identité RRAS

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
  dormant/quarantaine produisent `DormantOrQuarantined` pour IKEv2. Leur absence
  ne prouve pas que la session est utilisable ; `rasQuarState`, les routes et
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
