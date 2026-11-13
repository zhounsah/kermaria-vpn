# Phases 11 et 12 — résultat du lot Sol / Terra

13 novembre 2026, Europe/Paris. **PASS pour le lot de code et ses validations locales ; phases 11/12 toujours PARTIAL.** Aucun nouveau tunnel, trafic natif ou déploiement n'est qualifié.

## Dépôt et livraison

- Worktree : `C:\Users\zhounsah\Documents\Dev\Kermaria VPN\.codex\worktrees\s11-s12-sol-terra-20261113`.
- Branche : `orchestration/s11-s12-sol-terra-20261113`.
- Base vérifiée, propre au démarrage : `d8206e14a1c28941594019ff63c74188ffdd9de5`.
- Cinq commits de code distincts, revus puis intégrés ci-dessous. Le commit qui contient ce rapport livre aussi le plan, le contrat IKEv2, le script et les preuves ; son identifiant se lit avec `git log -1 -- docs/RAPPORT_PHASES_11_12_SOL_TERRA_20261113.md`.
- Le checkout `main` n'a reçu aucune écriture de ce lot. Sa lecture finale retrouve notamment les modifications de `backlog/LOTS_CODEX.md` et `docs/ETAT_IMPLEMENTATION.md`, ainsi que d'autres fichiers non suivis provenant d'activités extérieures ; aucun n'a été intégré ici.

## Délégation réelle et revue

Les trois appels ont utilisé explicitement `model=gpt-6.1-terra` et `reasoning_effort=high`, acceptés par l'outil multi-agent. L'outil a renvoyé trois identifiants réels. Il ne fournit pas d'attestation interne du backend ; l'agent A indique lui-même ne pas voir un identifiant de modèle plus précis. Aucun autre modèle ni agent supplémentaire n'a été lancé pour ce lot.

| Mission | Agent réel | Périmètre effectivement modifié | Résultat revu / commit |
| --- | --- | --- | --- |
| Terra A — 11.1 | Noether, `01a1d694-d62d-7ff1-8dfb-aad7b47191cb` | `server/web/.gitignore`, `src/ManagedAdaptersSection.tsx`, `src/adapterRequest.ts`, `tests/adapter-request.test.mjs` | Import retardé refusé si poste, organisation, enrôlement, révision, droits, opération pendante, configuration ou brouillon ont changé. Refus d'écraser un brouillon modifié et du dépassement de révision entière JavaScript. `1fe7fcdb`. |
| Terra B — 11.2 | Curie, `01a1d695-3105-7733-b92d-cfcdf0a13008` | `Kermaria.Agent/NetworkChangeSet.cs`, `Kermaria.Client.Tests/NetworkChangeSetTests.cs` | Seuls `Absent` et `Owned` permettent de conclure le rollback ou de tenter une suppression vérifiée. Toute valeur inconnue conserve l'objet et le journal ; reprise testée après retour à un état connu. `dd15af23`. |
| Terra C — 12.2 | James, `01a1d695-3204-75d2-9a46-dab4d815feab` | `Kermaria.Agent/AlwaysOnSupervisor.cs`, `AlwaysOn.Tests/Program.cs` | Arrêt : nettoyage d'une demande gérée, même non acquittée, avec un jeton indépendant du jeton annulé. Échec de nettoyage : audit `cleanup_unconfirmed` et instance bloquée. `9ecbed54`. |

Les write sets sont disjoints. Les trois agents ont modifié directement ce worktree, sans committer. Sol a relu les diffs, exécuté les suites concernées et créé les commits sélectifs. Aucun conflit Git à résoudre ; aucune reprise aveugle du bilan des agents. Les agents sont fermés en fin de lot.

## Travaux transversaux Sol

### 12.1 — un protocole par intention de connexion

Commit `5f65c1d5` : le contrôleur conserve le protocole accepté avec l'intention de connexion et le transmet à `L3ActiveSession`. La relecture du catalogue et chacun des trois chemins de résolution — profil administré natif, profil natif LAB, profil Kermaria — vérifient cette sélection avant le lancement du fournisseur. Les retries gardent le même protocole. Un profil conservant son identifiant mais changeant de fournisseur exige une nouvelle demande explicite ; le défaut ne devient pas un repli implicite.

Le catalogue global existant reste la référence des quatre identifiants. Les gardes sont exercés par la matrice 4 × 4 et les cas de relecture/reconnexion. Il s'agit de tests de contrat ; aucune course réelle entre IPC, SCM et changement de fichier système n'est revendiquée.

### 12.3 — fencing de l'ancienne incarnation

Commit `4ceb3952` : `LabCluster.acquire` ne dispense plus du fencing une reprise sous le même nom de nœud. Un nom identique ne prouve pas que l'ancienne incarnation a cessé de transférer. Le test ajouté échouait avant correction : `Ok(())` au lieu de `Err(FenceUnavailable)` après redémarrage de A. Il passe après correction, exige aussi l'effet vérifié du fencing et refuse l'ancienne époque.

La suite comprend désormais sept scénarios déterministes et treize tests multiprocessus sur Windows. Le banc existant vérifie notamment journaux durables, exclusion de propriétaires concurrents, redémarrages, partitions et rejet d'ancienne époque. Ce sont de vrais processus locaux pilotant un point d'accès simulé ; **pas un consensus distribué, un fencing matériel ni une bascule VPN**. Aucun nouveau prototype parallèle n'a été créé.

### 12.4 — contrat IKEv2 et liaison de la preuve native

Le même commit `5f65c1d5` renforce `ActiveSessionEvidence.Capture` : protocole/transport concordants, preuve native présente et négociée, puis protocole, IfIndex et adresse exacts avant la lecture des routes/DNS et la publication des compteurs. Les preuves d'un autre fournisseur, d'une autre interface/adresse, absentes ou non négociées sont refusées. Le test d'observation divergente atteignait auparavant la recherche d'interface OS au lieu du refus d'authentification attendu ; il échouait avant correction et passe après.

Le [contrat d'interopérabilité](CONTRAT_INTEROP_IKEV2_20261113.md) précise les frontières profil, identité, autorisation, confirmation mTLS, projection cryptographique, observation et fermeture. Les suites Windows existantes ont été exécutées : 96 contrôles RAS et 79 contrôles transport RRAS. Aucun listener RRAS, appel RAS de connexion, SA IPsec ou transfert réseau n'a été créé pour cette validation.

## Validation indépendante et preuves

Commande reproductible depuis le worktree :

```powershell
./lab/s11-s12-sol-terra/Validate-Local.ps1
```

Le [manifeste de validation](../lab/evidence/s11-s12-sol-terra-20261113/validation.json) contient les treize commandes, leurs arguments, horodatages et codes de retour. Les fichiers `.txt` voisins contiennent leurs sorties brutes. Les [empreintes des sources](../lab/evidence/s11-s12-sol-terra-20261113/source-files.json) permettent de rattacher ces sorties au code conservé.

| Vérification | Résultat final | Portée réelle |
| --- | --- | --- |
| Web `npm test` | **PASS — 66/66**, 0 échec | Tests Node de contrats/API simulée, y compris import concurrent et dernière révision entière sûre |
| Web `npm run build` | **PASS** | TypeScript et bundle Vite ; aucun navigateur ni backend distant qualifié |
| Build `Kermaria.Agent.Tests`, Release, `-warnaserror` | **PASS — 0 avertissement, 0 erreur** | Compilation de l'agent et des dépendances concernées ; aucun WDK |
| `--protocol-selection` | **PASS** | Matrice des 16 choix, IPC, sélection conservée, protocole inconnu/doublon/null refusé |
| `--multiprotocol` | **PASS — 112 assertions** | Fixtures locales, liaison de preuve native et ordre confirmation/observation |
| `AlwaysOn.Tests` | **PASS — suite Sprint 12.2 et 14 régressions, 0 échec** | Doubles, challenge contrôlé, journal de test, arrêt et nettoyage incertain |
| Build `Kermaria.Client.Tests`, Release, `-warnaserror` | **PASS — 0 avertissement, 0 erreur** | Compilation ; seule la suite réseau ciblée est exécutée |
| `--sprint11-2-network` | **PASS** | Routes, NRPT, journal, rollback et multi-adaptateurs sur doubles ; aucune mutation OS |
| `Kermaria.NativeRas.Tests` | **PASS — 96/96** | Contrats synthétiques et lecture ACL locale de `C:\` ; aucun appel RAS ni réseau |
| `Transport.Tests` | **PASS — 79 contrôles** | Contrats RRAS synthétiques, pas de mutation Windows |
| `cargo ... test -p kvp-ha-lab --offline --locked` | **PASS — 20/20** | 13 tests multiprocessus et 7 scénarios ; GNU Windows |
| Format Rust de `kvp-ha-lab` | **PASS** | `cargo ... fmt -p kvp-ha-lab -- --check` |
| `git diff --check` | **PASS** | Hygiène du diff |

Échecs intermédiaires : les régressions réseau et arrêt Always On ont été observées en échec par leurs agents avant correction ; Sol a relancé leurs suites corrigées. Sol a aussi observé les échecs HA et de liaison de preuve native décrits plus haut. Le premier essai Rust MSVC a échoué faute de `link.exe` dans l'environnement ; l'outil GNU Windows déjà installé a ensuite compilé et exécuté les tests. Il s'agissait d'un linker absent, pas d'un refus de politique. Aucun refus du signataire n'a été retenté.

## Fonctionnalités natives réellement validées

**Aucune nouvelle fonctionnalité VPN native de bout en bout dans ce lot.** Les faits historiques Speed8, WPF, rev4 et Wintun du plan ne deviennent pas des validations actuelles par ces tests. Le lot livre des correctifs exécutables et compilés sur les chemins existants, avec preuves locales. Il ne prouve ni publication centrale authentifiée jusqu'au moteur, ni route/DNS Windows effective, ni session Always On, ni négociation IKEv2 entre deux machines, ni failover HA.

`UnavailableAlwaysOnPlatform` reste en place. TLS 1.3, validation de certificat, révocation et garde NRPT restent conservés. Le délai de nettoyage Always On de cinq secondes est porté par un jeton ; sa durée réelle dépend de la coopération de la plateforme future, sans garantie d'interruption forcée.

## Blocages et conservation

- **Autorité native :** aucun jeu d'identité/politique courant n'a été émis ou présumé disponible. Le véritable signataire Rust et son journal rev3 restent soumis au refus antérieur. Aucun compte, outil, agent ou hôte de substitution n'a été utilisé.
- **Always On :** fournisseur de confiance indépendant et backend complet toujours manquants ; pas d'activation native annoncée.
- **HA/IKEv2 :** pas de banc cible identifié avec retour arrière vérifié pour ce lot. Les contrats et tests locaux ne donnent pas l'autorisation d'administrer la production.
- **Nettoyage :** le contrôle automatique a refusé les suppressions récursives demandées par B/C ; aucun motif détaillé n'a été fourni. Ces suppressions n'ont pas été retentées par Sol. Les sorties et caches restent exclus de Git ; l'[inventaire partiel des dossiers conservés](../lab/evidence/s11-s12-sol-terra-20261113/retained-artifacts.json) mesure **469 810 711 octets**, hors autres `bin/obj`. Aucun espace libéré n'est confirmé. Le lot n'a produit ni remplacé aucun MSI.
- **Périmètre :** aucun fichier pilote, NDIS, WDK, KVD2, IOCTL, signature ou recette PnP n'est modifié/exécuté. Aucune intervention sur HOME.BZH, SRV-24/25, AD, GPO, VLAN ou SoftEther. Aucun service ni VM lancé ou reconfiguré.

## Prochaines priorités

1. **11.1 :** qualifier une décision administrative authentifiée, la publication et la même révision effectivement observée dans Web, service et moteur sur une machine de LAB enrôlée.
2. **11.2 :** sur une VM KVP exactement identifiée et restaurable, avec identité et politique obtenues par une voie autorisée, prouver route privée sur le deuxième adaptateur, trafic bidirectionnel et retrait exact sans toucher une route étrangère. NRPT reste un chantier distinct tant que sa suppression sûre n'est pas acquise.
3. **12.2 :** raccorder une autorité indépendante et un backend de connexion lié à l'identité ; exercer l'arrêt, la révocation et la reprise native avant toute activation Always On.
4. **12.1/12.4 :** appliquer la recette du contrat IKEv2, puis celle de chaque autre protocole, avec refus de changement implicite du protocole choisi.
5. **12.3 :** choisir et qualifier consensus, témoin et fencing indépendant sur banc privé ; démontrer extérieurement l'absence de double propriétaire avant une bascule VPN.

La phase 10 reste suspendue. Ces priorités ne sont ni un déploiement autorisé ni une promesse d'exécution en arrière-plan.
