# Plancher Always On — prototype LAB_ONLY

Le superviseur vérifie la signature et la validité avant d'enregistrer la révision et les empreintes SHA-256 des octets de la politique et de la clé publique. Il synchronise deux journaux avant toute demande de connexion. Une révision inférieure, ou égale avec des octets ou une clé différents, est refusée. La même politique à la même révision est acceptée après redémarrage. Une erreur de stockage bloque le superviseur et déclenche la réconciliation de toute session qu'il gère ; elle ne doit pas interrompre le démarrage SCM. L'adaptateur actuel ne fournit toujours aucune politique ni connexion.

Les fichiers `always-on-revision.log` et `always-on-revision.guard` doivent déjà exister dans le répertoire machine protégé du pilote, initialisés chacun avec les octets UTF-8 `KVP-ALWAYS-ON-REVISION-1` suivis d'un saut de ligne LF. Aucun initialiseur ni mécanisme de réparation automatique n'est fourni. Le service vérifie par nom le chemin local, les ACL et les attributs de redirection ; cela ne prouve pas l'identité des handles ni l'absence de remplacement concurrent. En outre, une absence, une corruption, une divergence, un verrou occupé ou une erreur d'écriture bloque Always On. Les fichiers ne sont jamais créés à partir d'une absence : leur initialisation et toute récupération doivent relever d'une procédure autorisée, avec un plancher fiable indépendant. Ne pas recréer des fichiers vides pour contourner un refus.

Les deux journaux détectent un retour arrière d'un seul fichier et une écriture interrompue ; ils ne détectent pas une restauration coordonnée des deux fichiers ni une modification par un administrateur privilégié. La résistance aux snapshots exige un ancrage externe indépendant. Les garanties de synchronisation après coupure matérielle, le provisionnement, les ACL en conditions SCM et la récupération ne sont pas qualifiés nativement. Les tests utilisent des fichiers temporaires et des doubles, sans tunnel, routes ou DNS réels. Always On opérationnel reste NO-GO.


## Supervision et confiance indépendante

Le superviseur exige désormais une autorité de confiance indépendante : elle doit lier les octets de politique à des handles protégés, contrôler les ancêtres et les reparse points, fournir l'empreinte de clé et un plancher fiables, puis vérifier et avancer une révision anti-retour arrière externe. Cette opération doit être durable et idempotente pour les mêmes révision, empreinte de document et clé ; une révision égale divergente et toute révision inférieure doivent être refusées. Il compare l'empreinte de la clé en temps constant et utilise le plancher de cette autorité plutôt que celui fourni par l'enveloppe. Après acceptation de la révision, une avance du plancher jusqu'à cette révision est permise ; une régression ou une avance au-delà est refusée, puis l'autorité revalide les empreintes avant connexion. En l'absence d'autorité ou si une vérification échoue, aucune connexion n'est demandée ; le service reste démarrable. L'implémentation installée passe explicitement une autorité absente et une plateforme indisponible.

Après chaque challenge, y compris pour une session initialement `Connecting` ou `Connected`, le superviseur relit la politique, contrôle de nouveau sa provenance et l'ancrage, puis relit l'identité et l'état de session. Il contrôle ensuite l'arrêt et la validité temporelle avant de demander une connexion ou de poursuivre la supervision. Une nouvelle demande exige deux observations `Disconnected` ; seul le dernier état vérifié `Connected` permet de réinitialiser le backoff. Les octets signés sont copiés avant les attentes asynchrones. Ces contrôles réduisent les écarts observables mais ne constituent pas une réservation atomique : le futur contrôleur devra lier à nouveau la politique, l'identité, la session et le profil lors de la connexion.

Le contrat `IAlwaysOnTrustAuthority` n'est pas une preuve : aucune implémentation installée de handles anti-reparse, de pin provisionné ni d'ancrage externe n'est fournie. Les tests Windows emploient des doubles et des fichiers temporaires ; ils ne qualifient ni les ACL SCM, ni un remplacement concurrent de chemin réel, ni une restauration de snapshot. Le test de supervision ne crée aucun tunnel, route ou règle DNS. Toujours NO-GO pour l'auto-connexion opérationnelle.

## Consolidation locale du 6 novembre 2026

Base examinée : `c257eb12aeaf15193b90f310895ec363b44e5adf`, branche `codex/s12-alwayson-ha-consolidation`, worktree exclusif `BuildRuns/s12-alwayson-ha-consolidation/source`. Les modifications Always On restent limitées au présent sous-projet Agent.

**Lacune reproduite avant correction.** La revalidation après challenge était réservée à l'état initial `Disconnected`. Pour une session gérée initialement `Connecting` ou `Connected`, une suppression de la source, un refus de l'ancre indépendante, un changement d'identité ou une mise en quarantaine pendant l'attente du challenge laissaient réussir le cycle sans réconciliation. Les huit régressions attendues en refus échouaient, alors que les deux contrôles sans changement passaient : **2/10, code 1**. La correction mutualise les contrôles existants pour les trois états, sans nouvelle autorité ni nouveau chemin d'activation. En cas de perte constatée, le blocage persiste et la session gérée est réconciliée une seule fois.

Le petit projet `AlwaysOn.Tests/AlwaysOn.Tests.csproj` lie directement les trois sources Always On et le banc existant `Kermaria.Client.Tests/AlwaysOnSprint122Tests.cs`, sans modifier ce dernier. Une seule fixture supplémentaire réunit les interfaces de plateforme, d'autorité et de challenge. Les dix régressions couvrent les deux états et quatre pertes, plus les deux contrôles sans perte ; elles suspendent réellement le cycle avec une tâche de challenge non terminée. La politique signée est lue depuis un fichier local, la perte de source supprime réellement ce fichier et le vrai `AlwaysOnRevisionJournal` écrit ses deux journaux. L'ECDSA utilise la bibliothèque .NET avec une clé éphémère en mémoire. Les déclarations d'identité, d'ancrage, de session, de connexion et de réconciliation restent des doubles : leurs compteurs ne prouvent aucune opération réseau native. Aucun autre harnais n'est ajouté.

Commandes exécutées depuis la racine du worktree :

```powershell
# Avant correction du superviseur : code 1, 2/10.
& ./windows/client/Kermaria.Agent/AlwaysOn.Tests/Run-Tests.ps1 -RegressionsOnly

# Après correction : code 0, banc existant réussi et 10/10 régressions.
& ./windows/client/Kermaria.Agent/AlwaysOn.Tests/Run-Tests.ps1

# Compilation Agent : code 0, aucun avertissement ni erreur.
$agentRoot = Join-Path $PWD 'windows/client/Kermaria.Agent'
$artifacts = Join-Path $agentRoot 'artifacts/always-on-tests'
$env:TEMP = Join-Path $artifacts 'temp'
$env:TMP = $env:TEMP
$env:DOTNET_CLI_HOME = Join-Path $artifacts 'dotnet-home'
$env:NUGET_PACKAGES = Join-Path $artifacts 'packages'
$env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
$env:DOTNET_NOLOGO = '1'
dotnet build windows/client/Kermaria.Agent/Kermaria.Agent.csproj --configuration Release --disable-build-servers
```

Le script de test place ses temporaires et caches sous `Kermaria.Agent/artifacts/always-on-tests`, puis restaure les variables de son processus. Les sorties de compilation ordinaires restent sous les répertoires `bin` et `obj` de l'Agent et du projet de test. Le glob de compilation de l'Agent exclut explicitement `AlwaysOn.Tests/**/*.cs`. Environnement observé : Windows x64, SDK .NET `10.0.403`, runtime `10.0.14`.

**État exact : compilé et testé localement ; superviseur toujours prototype `LAB_ONLY`, produit NO-GO.** `Program.cs` conserve `UnavailableAlwaysOnPlatform` et `trust: null`. Aucune autorité indépendante installée, réservation atomique, connexion automatique, session native, route, DNS, pilote, VM ou hyperviseur n'a été activé ou modifié. La résistance au rollback externe, le fencing et le cycle réseau natif ne sont pas qualifiés par ce banc. Le [bilan HA local](../../../crates/kvp-ha-lab/README.md) distingue les essais de processus Windows et le fencing d'infrastructure non développé ; phase 10E toujours suspendue.
## Vérification isolée à ancrage indépendant

`AlwaysOnPinnedPolicyVerifier` vérifie une politique bornée avec une empreinte SHA-256 de clé publique fournie indépendamment, puis utilise le journal de révision existant. La signature invalide, une autre clé, le rejeu et la divergence à révision égale sont refusés avant résultat positif. Ce composant n’est **pas branché au service** : aucune source installée de clé, lecture protégée sur handle ou identité machine/utilisateur fiable n’est livrée. Les contrôles par nom existants ne prouvent pas l’absence de remplacement concurrent des fichiers ou ancêtres ; aucun test de remplacement de chemin réel ni qualification des ACL/owner/reparse n’est revendiqué. Le superviseur conserve la plateforme indisponible et ne connecte pas. Les tests utilisent des clés éphémères et un journal temporaire ; le retour arrière coordonné des deux journaux reste possible sans ancrage externe.
