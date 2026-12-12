# Client SSTP Windows — Sprint 12.6

**Activation publique désactivée, connexion `Unknown`. Aucun client SSTP connecté démontré.**

Tranche actuelle : base `4bf9a8bb216995994842b6455ec73cd41a336ec1`, branche
`codex/s12-sstp-dial-lifecycle`, worktree
`C:\Users\zhounsah\AppData\Local\KermariaVPN\BuildRuns\s12-sstp-dial-lifecycle`.
Consignes lues : `AGENTS.md`, `backlog/LOTS_CODEX.md`,
`docs/REPRISE_AGENT_PHASE10.md` et le contrat `ROUTE_SNAPSHOT.md`.
Seuls ce module, ses tests directs et sa documentation sont modifiés.

La bibliothèque utilise le client RAS Windows maintenu, avec les bindings
Microsoft.Windows.CsWin32 **0.3.367**, cible .NET 10 / Windows **x64**, imports
limités à System32. Aucune pile SSTP/TLS maison. Elle contient désormais :

- Une inspection native consultative de PBK préexistant (`WindowsSstpInspector`).
- Un observateur natif de routes IPv4 (`WindowsRouteSnapshotObserver`).
- Un cœur de cycle de vie asynchrone interne (`SstpDialLifecycle`), testable par
  injection d'autorité, d'adaptateur RAS et d'observations de session.
- Un adaptateur compilé de `RasDialW`, `RasGetConnectStatusW`,
  `RasGetProjectionInfoEx` et `RasHangUpW`. Son démarrage est refusé avant
  allocation ou appel RAS : aucune capacité native ne peut être produite.

`WindowsSstpLifecycle.ConnectAsync` retourne toujours `ActivationDisabled`,
`LaunchEnabled=false` et `Connection=Unknown`. Aucune fabrique publique de capacité,
aucune injection publique, aucun commutateur d'environnement ne permet un dial.
Le module n'est raccordé ni à WPF, ni au service, ni à l'admission produit.
Le candidat positif du cœur existe uniquement sur fixtures internes ; il ne
publie jamais `Connected`. Voir [LIFECYCLE.md](LIFECYCLE.md) pour les états,
les contrats et les garanties manquantes, et [VALIDATION_DIAL.md](VALIDATION_DIAL.md)
pour les résultats actuels.

## Inspection PBK préexistante

`WindowsSstpInspector.Inspect(SstpInspectionRequest, CancellationToken)` ne modifie
aucune configuration. Les données demandées n'ont aucune valeur active par défaut :

| Champ | Contrôle consultatif |
| --- | --- |
| `Scope` | Exactement `LAB_ONLY`. |
| `ApprovalReference` | Référence ASCII bornée à 96 caractères. Ce texte n'est pas une autorisation. |
| `PhonebookPath` | Chemin local absolu `.pbk`, existant, lecteur fixe ; refus UNC, namespace de périphérique, ADS, traversée et composants ambigus. |
| `PhonebookSha256` | 64 caractères hexadécimaux, comparaison en temps constant. Ce pin n'est pas une signature. |
| `EntryName` | Nom ASCII explicite borné, préfixé `LAB_ONLY-`. |
| `EntryId` | GUID attendu non nul, comparé au GUID Windows. |
| `ApprovedDevHost` | DNS ASCII explicite, comparé à la destination RAS ; IP, URL, port et suffixe point refusés. |

Le fichier est ouvert avec `FileShare.Read`, sans partage écriture/suppression,
et conservé pendant la lecture RAS. Taille autorisée : 1 octet à 1 Mio.
Les points de réanalyse observés sont refusés. Le propriétaire du handle doit
être le SID courant, SYSTEM ou Administrateurs ; DACL protégée, non vide,
sans autorisation pour un autre SID ; ACE inconnue/conditionnelle refusée.
Empreinte et contrôles sont relus après RAS. Aucune modification d'ACL par la bibliothèque.

Le lecteur conserve aussi un handle Windows sur chaque dossier parent du PBK
pendant la réouverture par RAS. Il demande FILE_TRAVERSE sans partage DELETE
et rejette les points de réanalyse. Le contrôle natif vérifie le refus de
l’accès DELETE sur le parent pendant la lecture et sa restitution après un
succès ou une erreur. La validation de la configuration EAP externe, la
propriété exclusive de la connexion et l’autorisation du dial restent à établir.

`RasGetEntryPropertiesW` utilise au plus deux appels (taille puis lecture), un
tampon zéro-initialisé de 64 Kio maximum, effacé et libéré systématiquement.
Croissance au second appel, taille/structure/UTF-16 invalide et erreur refusent
le résultat. Aucun retry non borné, layout RAS manuel ou processus externe.

La configuration exige VPN, device VPN, `VS_SstpOnly`, GUID et destination exacts,
EAP et absence d'authentifications PPP concurrentes. Elle refuse alternatives,
multilink supérieur à un sous-lien, redial/reconnexion, passerelles par défaut
IPv4/IPv6, identité de logon, PSK, scripts/DLL externes, prérequis PBK/entrée et
`dwfOptions3` non nul. C'est un sous-ensemble conservateur ; il ne valide pas
exhaustivement EAP, le certificat, le chiffrement négocié ou la configuration OS.

Tous les résultats d'inspection restent `LaunchEnabled=false` et
`Connection=Unknown`. `ConfigurationMatchesLaunchDisabled` signifie seulement
que cette comparaison a passé. `NativeUnavailable` n'atteste pas une déconnexion.
L'annulation ne peut interrompre Win32 synchrone déjà engagé.

## Routes, cycle de vie et secrets

Le [contrat des routes](ROUTE_SNAPSHOT.md) décrit `GetIpForwardTable2`, la
corrélation LUID/index et la comparaison exacte des préfixes privés canoniques.
Ce lecteur est consultatif et ne crée/supprime aucune route. Sa comparaison pure
est réutilisée dans le cœur de cycle de vie ; le fournisseur natif liant le
handle RAS, la session, la politique signée, la projection et l'interface manque.

Aucun mot de passe, jeton, identité EAP ou certificat privé réel n'a été lu ou
transmis. Aucun `RasGetCredentials`, `RasGetEntryDialParams`, `RasGetEapUserIdentity`,
`RasSet*`, prompt, `rasdial.exe` ou shell de dial n'est appelé. Le code dormant
prépare une identité EAP explicitement approuvée et des buffers natifs conservés
jusqu'au teardown ; leur acquisition et leur qualification native restent absentes.
Aucune garantie d'absence d'identité ambiante ne découle de champs vides : c'est
une des raisons pour lesquelles la porte native demeure fermée.

Les données sensibles ont des représentations masquées. Les résultats contiennent
uniquement phases, raisons et codes numériques ; aucun texte d'exception n'est publié.
Aucun profil ni certificat n'est créé. Aucun dial ou hangup sur l'hôte, aucune
opération VM/Hyper-V ou CA. HOME.BZH et phase 10E restent hors périmètre.

## Builds et tests

Depuis la racine du worktree, SDK .NET 10 / Windows x64 :

```powershell
dotnet build windows/client/Kermaria.Sstp.Tests/Kermaria.Sstp.Tests.csproj -c Debug
dotnet build windows/client/Kermaria.Sstp.Tests/Kermaria.Sstp.Tests.csproj -c Release
dotnet run --project windows/client/Kermaria.Sstp.Tests/Kermaria.Sstp.Tests.csproj -c Release --no-build -- --fixtures
dotnet run --project windows/client/Kermaria.Sstp.Tests/Kermaria.Sstp.Tests.csproj -c Release --no-build -- --native
dotnet run --project windows/client/Kermaria.Sstp.Tests/Kermaria.Sstp.Tests.csproj -c Release --no-build -- --route-fixtures
dotnet run --project windows/client/Kermaria.Sstp.Tests/Kermaria.Sstp.Tests.csproj -c Release --no-build -- --route-native
dotnet run --project windows/client/Kermaria.Sstp.Tests/Kermaria.Sstp.Tests.csproj -c Release --no-build -- --dial-fixtures
dotnet run --project windows/client/Kermaria.Sstp.Tests/Kermaria.Sstp.Tests.csproj -c Release --no-build -- --dial-native
```

Le banc n'accepte aucun PBK, endpoint, identité ou commande de dial en argument.
`--fixtures`, `--route-fixtures` et `--dial-fixtures` utilisent des données fabriquées.
`--native` utilise seulement un PBK synthétique vide créé/supprimé sous les artefacts
du projet ; il vérifie ses ACL et son verrou de partage. Aucun profil réel n'est créé.
`--route-native` lit les routes OS ; `--dial-native` lit statut/projection sur handle
nul et vérifie le refus avant démarrage. Ces essais natifs ne qualifient aucun SSTP.

Les rapports [VALIDATION.md](VALIDATION.md) et [VALIDATION_ROUTES.md](VALIDATION_ROUTES.md)
décrivent les tranches historiques d'inspection/routes, avant l'ajout des imports
de dial. Le rapport actuel est [VALIDATION_DIAL.md](VALIDATION_DIAL.md).
Aucune qualification Windows Server 2025, x86/ARM64, PKI, session ou trafic VPN.

## Références Microsoft officielles

- [RasGetEntryPropertiesW](https://learn.microsoft.com/en-us/windows/win32/api/ras/nf-ras-rasgetentrypropertiesw).
- [RasDialW](https://learn.microsoft.com/en-us/windows/win32/api/ras/nf-ras-rasdialw).
- [RasGetConnectStatusW](https://learn.microsoft.com/en-us/windows/win32/api/ras/nf-ras-rasgetconnectstatusw).
- [RasGetProjectionInfoEx](https://learn.microsoft.com/en-us/windows/win32/api/ras/nf-ras-rasgetprojectioninfoex).
- [RasHangUpW](https://learn.microsoft.com/en-us/windows/win32/api/ras/nf-ras-rashangupw).
- [RasGetEapUserIdentityW](https://learn.microsoft.com/en-us/windows/win32/api/ras/nf-ras-rasgeteapuseridentityw).
- [RASPPP_PROJECTION_INFO](https://learn.microsoft.com/en-us/windows/win32/api/ras/ns-ras-rasppp_projection_info).
- [GetIpForwardTable2](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-getipforwardtable2).
