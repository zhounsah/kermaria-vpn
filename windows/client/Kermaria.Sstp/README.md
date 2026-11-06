# Client SSTP Windows — Sprint 12.6, tranche native consultative

**Lancement désactivé, connexion `Unknown`, aucun client SSTP connecté démontré.**
La bibliothèque `Kermaria.Sstp` implémente une inspection locale réelle via
`Rasapi32!RasGetEntryPropertiesW`. Elle prépare l'intégration du client RAS Windows
maintenu, sans pile SSTP/TLS maison. Elle n'implémente pas encore le dialer
`RasDial`/`RasHangUp`. Ces deux fonctions ne sont pas importées : aucun paramètre,
variable d'environnement ou résultat d'inspection ne peut activer une connexion.
La bibliothèque n'est raccordée ni à WPF, ni à l'agent, ni à l'admission produit.

Le travail part de `57b2bed44c95161ccca62f44a7df27211c16977c`, dans le worktree
`s12-sstp-ras-client`, branche `codex/s12-sstp-ras-client`. Les consignes
`AGENTS.md`, `docs/REPRISE_AGENT_PHASE10.md`, `backlog/LOTS_CODEX.md` et
`windows/server/Kermaria.Rras/README.md` ont été consultées. Aucun document partagé
de statut de sprint n'est modifié ; ce fichier décrit uniquement ce module.

## Contrat livré

`WindowsSstpInspector.Inspect(SstpInspectionRequest, CancellationToken)` n'écrit
aucune configuration. Il exige les champs suivants, sans valeurs actives par défaut :

| Champ | Contrôle réalisé |
| --- | --- |
| `Scope` | Exactement `LAB_ONLY`. |
| `ApprovalReference` | Référence DEV explicite, caractères ASCII bornés, 96 caractères maximum. |
| `PhonebookPath` | Chemin absolu de lecteur local fixe, fichier `.pbk` existant ; pas de PBK implicite, UNC, namespace de périphérique, flux ADS, traversée `..` ou composant ambigu. |
| `PhonebookSha256` | 64 chiffres hexadécimaux ; comparaison du fichier ouvert en temps constant. |
| `EntryName` | Nom explicite ASCII borné, préfixé `LAB_ONLY-` ; pas d'entrée vide ni de valeurs RAS par défaut dans l'API publique. |
| `EntryId` | GUID attendu non nul, comparé au `guidId` retourné par Windows. |
| `ApprovedDevHost` | Hôte DNS ASCII explicite, comparé sans distinction de casse à la destination RAS ; URL, port, adresse IP, suffixe point et caractères de contrôle refusés. |

Le nom `LAB_ONLY`, la référence et le GUID **ne constituent pas une autorisation**.
Ils doivent venir d'une autorité DEV indépendante restant à intégrer. Un appelant
peut inventer ces champs : leur correspondance n'accorde aucun droit réseau et ne
vérifie ni l'identité DEV du serveur, ni sa résolution DNS, ni son certificat.

Le fichier est ouvert en lecture avec `FileShare.Read`, sans partage écriture ou
suppression, conservé pendant la lecture RAS. Taille : 1 octet à 1 Mio. Les points
de réanalyse observés sur le fichier et les parents sont refusés. Le propriétaire
du fichier doit être le SID courant, SYSTEM ou Administrateurs ; la DACL du handle
doit être protégée, non vide et sans autorisation pour d'autres SID. Une ACE inconnue
ou conditionnelle est refusée ; les refus simples restent acceptés. L'empreinte et
ces contrôles sont relus après l'appel natif. L'ACL n'est jamais modifiée par la
bibliothèque. Cette règle restrictive peut refuser un PBK Windows habituel hérité.

**Limite de provenance :** les vérifications des parents utilisent leurs chemins ;
leurs ACL, identités de volume/fichier et protections contre le remplacement ne
sont pas attestées ni conservées sous verrou. RAS rouvre le PBK par son chemin,
sans consommer notre handle. Une substitution concurrente de parent, un montage,
un administrateur privilégié ou un autre état externe ne sont pas exclus par
ce contrôle. Le pin n'est pas une signature d'approbation et ne protège pas les
données EAP externes. Cette tranche détecte des anomalies mais ne fournit pas de
garantie atomique de provenance utilisable pour appeler `RasDial`.

La lecture native utilise les bindings Microsoft.Windows.CsWin32 **0.3.367**, en
**x64** explicite, et leurs imports limités à System32. Pas de layout RAS manuscrit.
Elle fait au maximum deux appels : taille, puis lecture, avec tampon zéro-initialisé
borné à 64 Kio, effacé puis libéré systématiquement. Une taille invalide, une croissance au
second appel, une erreur native, une structure ou une chaîne UTF-16 invalide
refusent le résultat. Aucun retry non borné.

La configuration comparée exige `RASET_Vpn`, `RASDT_Vpn`, `VS_SstpOnly` exact,
destination et GUID attendus. `SstpFirst`, `Default`, `ProtocolList` et toute autre
stratégie sont refusés. Sont aussi refusés : destinations alternatives, multilink
supérieur à un sous-lien, redial, reconnexion automatique, passerelle par défaut
IPv4/IPv6, identité de logon implicite, PSK, chiffrement/script personnalisé,
DLL/script externe et entrée/PBK prérequis. EAP est exigé et les sélections PPP
concurrentes PAP/SPAP/CHAP/MSCHAP sont refusées. `dwfOptions3` non nul est refusé.
Il s'agit d'un sous-ensemble conservateur, pas d'une validation exhaustive de la
configuration EAP, des options restantes, du chiffrement négocié ou du système.

## Résultats, secrets et annulation

`ConfigurationMatchesLaunchDisabled` indique uniquement que les contrôles ci-dessus
ont passé. Tous les résultats ont `LaunchEnabled == false` et
`Connection == Unknown`, y compris en cas d'erreur, d'annulation ou de correspondance.
`NativeUnavailable` conserve éventuellement un code numérique, jamais une preuve
de déconnexion. Aucun handle de session n'est accepté ou publié par l'API publique.

Le module n'accepte, ne lit, n'enregistre ni ne transmet aucun mot de passe,
identifiant EAP, jeton ou certificat privé. Aucun `RasGetCredentials`,
`RasGetEntryDialParams`, UI d'authentification ou processus `rasdial.exe` n'est appelé.
Il ne journalise rien. Les chaînes de diagnostic des objets d'entrée/configuration
sont masquées ; le résultat contient seulement des enums et un code numérique.
Les tests affichent uniquement noms statiques de cas, tailles et codes d'erreur.

L'annulation est vérifiée avant les E/S, avant et après la lecture native. Elle ne
peut interrompre un appel Win32 synchrone déjà engagé ; aucune durée maximale
d'exécution native n'est garantie. Les buffers/fichiers sont libérés sur tous les
retours ordinaires et exceptions. Comme aucun dial n'est possible, aucune session
n'est créée, référencée, recherchée pour nettoyage ou déconnectée. Ceci ne qualifie
pas l'annulation ou le teardown d'un futur dialer.

## Blocages avant un véritable dialer

1. Une VM DEV isolée accessible par une voie autorisée et un point de retour vérifié,
   un PBK/une entrée **préexistants** explicitement approuvés, leur provenance, une
   cible DEV authentifiée et une PKI valide. Aucun de ces éléments n'a été fourni
   pour un dial ici. Le refus Hyper-V constaté par l'orchestrateur interdit de chercher
   une autre voie d'accès. Aucune opération VM/CA n'a été tentée.
2. Une autorité d'approbation indépendante liant SID utilisateur, fichier/volume,
   GUID d'entrée, pin, endpoint DEV, politique EAP et droits L3. Protéger toute la
   résolution du chemin contre les substitutions et maintenir cette garantie
   jusqu'à la consommation par RAS ; refuser si elle n'est pas démontrable.
3. Un modèle d'identité explicite, borné et testé : contexte utilisateur autorisé,
   politique EAP/certificat approuvée et refus des prompts inattendus. Ne pas
   utiliser des chaînes utilisateur/mot de passe vides comme solution de repli,
   car RAS peut utiliser les identifiants Windows courants. Pour EAP, examiner le
   contrat `RasGetEapUserIdentityW` non interactif, ses erreurs, sa mémoire et sa
   libération. Si un futur cas utilise `RasGetCredentialsW`, traiter son handle de
   mot de passe opaque comme un secret, sans interprétation ni journalisation,
   et vérifier sa liaison au principal approuvé. Ces fonctions ne sont pas appelées.
4. Propriété et courses : `RasDial` peut référencer une connexion existante. Un
   inventaire préalable ne ferme pas la course avec un autre processus. Définir et
   qualifier l'exclusivité ou une sémantique de référence sûre avant tout dial ; ne
   jamais adopter une session par son nom ni appeler `RasHangUp` sur un handle
   découvert pour contourner un doute de propriété. Pas de « nettoyage global ».
5. Implémenter un cycle asynchrone `RasDial` avec callback conservé, état sérialisé,
   échéances et annulation ; conserver le handle retourné même sur erreur. Pour
   une référence dont la propriété est prouvée, appeler `RasHangUp` exactement
   selon cette propriété puis attendre `ERROR_INVALID_HANDLE` de
   `RasGetConnectStatus`, dans une borne. Une expiration/erreur laisse le nettoyage
   inconnu/en quarantaine, sans réutilisation du handle ou nouveau dial automatique.
   L'arrêt du processus n'est pas une preuve de teardown.
6. Avant toute publication `Connected`, collecter le statut OS et son `dwError`,
   la projection PPP achevée/sans erreur, les adresses/interface de cette session,
   puis les observations locales de routes et de session corrélées à ce cycle.
   Prévoir baseline avant/après, absence de route par défaut, droits L3 attendus,
   réconciliation des courses et disparition après arrêt. La projection PPP seule
   ne distingue pas SSTP de PPTP/L2TP ; la stratégie configurée seule ne prouve pas
   le transport négocié. Tout manque ou contradiction conserve `Unknown`.
7. Recette native SSTP avec échec PKI/nom/révocation, rejet d'identité, mauvais
   endpoint, erreur après retour initial, session préexistante/concurrente,
   annulation dans chaque phase, perte réseau, arrêt et preuve de trafic privé.
   Aucun de ces scénarios de dial n'est couvert par les tests présents.

Le lecteur consultatif de routes IPv4 est désormais développé :
`WindowsRouteSnapshotObserver` utilise `GetIpForwardTable2` / `FreeMibTable`, avec
corrélation exacte LUID/index, destinations privées canoniques et refus des
ambiguïtés. Voir le [contrat de l'observateur](ROUTE_SNAPSHOT.md) et les
[preuves distinctes de cette tranche](VALIDATION_ROUTES.md). Il ne vérifie aucune
session SSTP et ne fournit aucune politique d'autorisation ; son raccordement à
une future qualification de session n'est pas développé.
Les inventaires RRAS serveur restent consultatifs et ne remplacent pas les
observations côté client. Aucun `Connected` ne découle d'un retour `RasDial` réussi.

## Builds et tests reproductibles

Depuis la racine du worktree, avec SDK .NET 10 et Windows x64 :

```powershell
dotnet build windows/client/Kermaria.Sstp.Tests/Kermaria.Sstp.Tests.csproj -c Debug
dotnet build windows/client/Kermaria.Sstp.Tests/Kermaria.Sstp.Tests.csproj -c Release
dotnet run --project windows/client/Kermaria.Sstp.Tests/Kermaria.Sstp.Tests.csproj -c Release --no-build -- --fixtures
dotnet run --project windows/client/Kermaria.Sstp.Tests/Kermaria.Sstp.Tests.csproj -c Release --no-build -- --native
```

Le binaire de tests accepte `--fixtures`, `--native`, `--route-fixtures` ou
`--route-native`, sans argument
d'identité, PBK utilisateur ou endpoint. Les valeurs `.invalid` et GUID de tests
sont des fixtures `LAB_ONLY`, jamais des valeurs actives de bibliothèque.

Les 17 cas `--fixtures` testent requêtes, stratégies, ambiguïtés, guid/endpoint,
hooks, routes par défaut, identité implicite, authentifications concurrentes,
UTF-16, tailles, annulation avant E/S, masquage, ACL fabriquées et absence
d'imports de dial/teardown/identifiants. Ils ne sont pas des observations RAS.

Les 8 cas `--native` exécutent réellement des API Windows sur cet hôte : lecture
RAS des valeurs par défaut, refus d'une entrée absente, statut et projection avec
handle nul, ACL du fichier ouvert, verrou de partage, pin incorrect et refus
de l'ACL non approuvée. Seul un PBK **synthétique vide**, sous
`Kermaria.Sstp.Tests/artifacts`, est créé et supprimé, avec une ACL propre au test.
L'entrée vide pour lire les valeurs OS n'est utilisée que par le banc interne.
Aucun profil utilisateur/système n'est lu ou créé ; aucun `RasSet*`, dial ou hangup.
Ces tests natifs de refus ne sont pas une validation d'une entrée SSTP réelle.

Résultats observés le 6 novembre 2026 : Windows 11 Entreprise build 26300, processus
x64, SDK .NET **10.0.403**. Voir [VALIDATION.md](VALIDATION.md) pour les commandes
finales et les résultats exacts. Aucun WDK/C compilé, serveur Windows Server 2025,
x86/ARM64, session SSTP, certificat, route ou trafic VPN qualifié. HOME.BZH reste
hors périmètre ; phase 10E suspendue et procédure CA refusée non reprise.

## Références Microsoft officielles consultées

- [RasGetEntryPropertiesW](https://learn.microsoft.com/en-us/windows/win32/api/ras/nf-ras-rasgetentrypropertiesw) : PBK explicite, tailles, entrée vide = valeurs par défaut, erreurs.
- [RASENTRY](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/legacy/aa377274(v=vs.85)) : GUID, endpoint VPN, `VS_SstpOnly` / `VS_SstpFirst`, alternatives et options.
- [RasDialW](https://learn.microsoft.com/en-us/windows/win32/api/ras/nf-ras-rasdialw) : asynchronisme, handles même sur erreur, connexions référencées, EAP.
- [RasHangUpW](https://learn.microsoft.com/en-us/windows/win32/api/ras/nf-ras-rashangupw) et [Disconnecting](https://learn.microsoft.com/en-us/windows/win32/rras/disconnecting) : arrêt et attente de suppression OS.
- [RasGetConnectStatusW](https://learn.microsoft.com/en-us/windows/win32/api/ras/nf-ras-rasgetconnectstatusw) : distinguer erreur d'appel et erreur de connexion `dwError`.
- [RasGetProjectionInfoEx](https://learn.microsoft.com/en-us/windows/win32/api/ras/nf-ras-rasgetprojectioninfoex) et [RAS_PROJECTION_INFO](https://learn.microsoft.com/en-us/windows/win32/api/ras/ns-ras-ras_projection_info) : projection PPP/IKEv2 et disponibilité après projection.
- [RasGetEapUserIdentityW](https://learn.microsoft.com/en-us/windows/win32/api/ras/nf-ras-rasgeteapuseridentityw) : mode non interactif, identité, allocation/libération.
- [RasGetCredentialsW](https://learn.microsoft.com/en-us/windows/win32/api/ras/nf-ras-rasgetcredentialsw) : mot de passe sauvegardé sous forme de handle opaque.
- [GetIpForwardTable2](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-getipforwardtable2) : table de routes locale et libération du tampon.
