# Sprint 12.7 — supervision API / Web Admin

6 novembre 2026 — LAB_ONLY. Pilote lu et propre au départ :
`C:\Users\zhounsah\AppData\Local\KermariaVPN\BuildRuns\p10-realdata-trial-01\source`,
branche `lab/p10-realdata-trial-01`, HEAD
`932b2ded9a1873d5d2ded2206348d8b3e5b80a6c`.
Branche de remise : `codex/s12-7-api-web-supervision-20261106` ; worktree
`C:\Users\zhounsah\AppData\Local\KermariaVPN\BuildRuns\s12-7-api-web-supervision-20261106\source`.
Code, contrat et tests : `ec39030c642feba19194134709ec5f65b676857d`.
Le commit de bilan est celui qui ajoute ce fichier (`git log --oneline -- server/control-api/SPRINT12_7_API_WEB_RESULTATS.md`).

## Fonction livrée et frontières

La page Diagnostics contient une supervision indépendante de l'état de santé
général du moteur. Elle lit le vrai endpoint existant de runtime, même si la
lecture générale du moteur est indisponible. Elle distingue la date de capture
et la date de chaque observation, affiche le PID **observé**, le hub/port,
la génération mTLS, la révision, le digest de politique et la corrélation
historique du cycle. Les identifiants complets restent consultables dans les
détails, sans certificat, clé ou jeton.

`held` reste **HOLD**, `quarantine` reste **Quarantine (quarantine)** et le
motif `cleanup_unconfirmed` reste exact. Les autres phases et motifs restent
les valeurs du protocole. Une capture vide signifie absence de tentative
observée ; aucun provider ni compteur n'est inventé. Ces données sont
historiques : aucune de ces phases ne démontre un état de connexion actuel.

La vue retire ses lignes avant chaque relecture, pendant l'actualisation
globale, après une erreur, au changement de session/organisation et dès que
la capture atteint cinq secondes. Les requêtes annulées ne peuvent pas
réintroduire une ancienne réponse. Il n'existe ni réessai automatique, ni
activation, ni fallback. Un 503 est affiché comme tel ; le 401 et le 403 sont
distincts. Les entiers hors précision sûre JavaScript sont refusés.

L'arrêt contrôlé n'est pas raccordable dans le périmètre autorisé : le moteur
de cette base n'expose que `GET /internal/v1/provider-runtime`, et son arrêt
HOLD dépend du callback interne `stop_requested`. Aucune commande HTTP
d'arrêt, aucun kill de PID ni détournement de la déconnexion QUIC n'est ajouté.
Une évolution moteur devra fournir une commande authentifiée ciblant le
cycle exact, avec journal durable/idempotence et preuve de récolte avant
confirmation ; une incertitude de nettoyage devra rester Quarantine.

```mermaid
flowchart LR
    Web["Web Diagnostics : session admin HttpOnly"] -->|"GET même origine, sans effet"| Api["API .NET : principal, permission runtime.read, audit durable"]
    Api -->|"Bearer de contrôle distinct, loopback"| Rust["Rust existant : historique ProviderRuntime"]
    Rust -->|"Capture no-store, phases et corrélations"| Api
    Api -->|"Contrat validé et frais, ou 503"| Web
    Policy["Politique signée / identité mTLS de laboratoire"] --> Rust
```

Le transport API → moteur reste le canal loopback avec jeton préexistant,
sans nouvelle authentification mTLS indépendante du serveur HTTP. Les tests
réels emploient une politique Ed25519 et une PKI éphémères de banc ; ils ne
qualifient pas l'autorité de production.

## Contrat authentification, ACL, audit et idempotence

Le [contrat HTTP local](provider-runtime.openapi.yaml) complète le document
[runtime existant](PROVIDER_RUNTIME.md), sans modifier le contrat moteur.

| Aspect | Comportement vérifié |
| --- | --- |
| Authentification | Session d'administration Web existante de quinze minutes ; Bearer local historique sans cookie ni Origin conservé. Aucune identité déduite du corps ou de la query. |
| ACL | `engine.provider.runtime.read` séparé de plan/connect ; admin seulement, auditeur et rôle inconnu refusés. Le Web affiche le refus et n'effectue pas de lecture sans permission. |
| Organisation | Issue du principal côté API, imposée à l'appel moteur ; toute query, organisation divergente ou génération entièrement nulle est refusée. |
| Lecture | GET sans mutation, sans clé d'idempotence ni motif. Relecture sans POST moteur et corrélation HTTP distincte à chaque appel. |
| Audit | Intention avant lecture et résultat `observed`/`unavailable` avant succès. Refus `forbidden`/`invalid_request`. Défaillance d'audit : 503, aucun succès servi. Corrélation de lecture distincte de celle du cycle. |
| Contrat moteur | Corps ≤128 Kio, délai ≤2 s, `no-store`, schéma exact, absence de doublons/champs inconnus, capture <5 s, date d'observation positive ≤capture, cohérence PID/motif/phase. |
| Indisponibilité | HTTP 503 conservé ; corps explicite `result=unavailable`, `reason=provider_runtime_unavailable`, `fallback=false` pour une lecture non vérifiable. Une défaillance d'audit peut produire un corps vide. |
| Plan/connect existants | 503 conservés. Le plan reste bloqué sur la propriété machine absente ; connexion ne produit pas Connected. Origine/CSRF, motif et clé stable de reprise des mutations restent couverts par les tests existants. |

## Vérifications et preuves

Tous les contrôles de remise ci-dessous ont terminé avec un code **0**.
Les sorties et SHA-256 sont conservés dans
[le répertoire de preuves](evidence/s12-7-api-web-supervision-20261106/checks.json).

| Contrôle | Résultat observé | Provenance / limite |
| --- | --- | --- |
| Build API .NET Release `-warnaserror` | 0 avertissement, 0 erreur — [sortie](evidence/s12-7-api-web-supervision-20261106/build-api.txt) | Build Windows réel ; aucun tunnel ni déploiement. |
| Suite d'intégration HTTP .NET | PASS — [sortie](evidence/s12-7-api-web-supervision-20261106/managed-tests.txt) | API réelle et moteur doublé. HOLD, Quarantine, perte de fraîcheur, no-store absent, rôle, query injectée, faux Connected, relecture sans POST et audit corrélé. Suites existantes CSRF/origine/idempotence persistante également réussies. |
| `npm test` | **25/25**, aucun ignoré — [sortie](evidence/s12-7-api-web-supervision-20261106/web-tests.txt) | Fixtures et doubles HTTP ; quatre nouveaux groupes de tests runtime. Aucun backend natif. |
| `npm run build` | PASS TypeScript et Vite — [sortie](evidence/s12-7-api-web-supervision-20261106/build-web.txt) | Compilation réelle, aucune preuve réseau. |
| Trois parcours Chromium | **3/3**, aucun ignoré — [sortie](evidence/s12-7-api-web-supervision-20261106/browser-tests.txt) | Vrai React/Chromium, API et moteur doublés. Connexion et planification existantes, nouvelle supervision, état HOLD/Quarantine, 503, rejet cross-org/faux Connected, expiration et interdiction auditeur sans lecture. |
| `real_engine_plan.py --prebuilt` | PASS — [sortie](evidence/s12-7-api-web-supervision-20261106/real-engine-tests.txt) | API .NET et serveur/sonde Rust réels, admission QUIC mTLS loopback, politique/PKI éphémères fixtures ; runtime **vide** réellement lu, plan refusé 503 `machine_ownership_unavailable`, arrêt/récolte pidfd confirmés. |
| `real_engine_plan.py --browser --prebuilt` | PASS — [sortie](evidence/s12-7-api-web-supervision-20261106/real-browser-tests.txt) | Web/Vite/.NET/Rust réels, **aucune interception HTTP** ; capture vide réelle, relecture, 403 auditeur audité, deux plans 503 et corrélations exactes, CSRF/origine/rejeu divergent refusés, nettoyage navigateur/Vite/API/sonde/moteur confirmé. |
| Python auxiliaire | 2 tests Job Windows + 4 tests de corrélation : PASS | Sous-processus inoffensifs pour le Job ; événements injectés pour la corrélation. Aucun backend VPN. |
| Contrat YAML et Git | YAML OpenAPI parsé ; `git diff --check` PASS | Ce contrôle de syntaxe ne vaut pas validation exhaustive OpenAPI. |

**Aucun HOLD natif, aucune Quarantine native et aucune connexion produit
n'ont été provoqués ou requalifiés par cette mission.** Les tests réels
observent l'absence de tentative dans un moteur neuf ; le banc QUIC n'est
pas une session du provider planifié. Aucune interface/route/DNS OS n'est créée.

Tentatives précédant la passe de remise : le premier appel complet a construit
le moteur dans le worktree puis échoué avant les tests .NET sur une variable
locale `auditReader` dupliquée dans le nouveau test. Le nom a été corrigé et
la suite .NET a repassé. Une seconde compilation Rust répétée a dépassé sa
limite de 180 secondes ; ce n'est pas un PASS de compilation. Les deux passes
réelles réussies utilisent ensuite **explicitement `--prebuilt`**, sans repli
automatique. Les SHA-256 exacts des deux binaires utilisés figurent dans les
sorties. Ces empreintes identifient les exécutables et ne sont pas, seules,
une attestation de provenance de leurs sources.

La première exécution simultanée des trois tests navigateur n'a pas abouti :
un test a échoué rapidement et les processus de test sont restés en attente
pendant le nettoyage. Le diagnostic complet de cet échec n'a pas été conservé.
Le nettoyage ferme désormais le navigateur avant Vite ; la commande de remise
exécute les tests en série pour éviter une concurrence sur leur configuration
de port. La passe corrigée 3/3 ci-dessus est celle conservée.

Recette visuelle : boucle IPv4 locale sur ports éphémères, Chromium,
1440×1000 et 390×844 sur doubles, 1440×900 sur le parcours réel. Identité de
page, contenu non vide, absence d'overlay Vite et d'erreur console applicative
inattendue, interaction et captures : PASS. La table mobile défile
horizontalement sans faire déborder la page ; elle est nommée et focusable.
Les réponses HTTP 401/403/409/503 intentionnelles sont distinguées des erreurs
console inattendues. Captures hors dépôt :

- `C:\Users\zhounsah\AppData\Local\KermariaVPN\NightRuns\s12-7-runtime-supervision-desktop.png` : Quarantine **fixture**, bureau.
- `C:\Users\zhounsah\AppData\Local\KermariaVPN\NightRuns\s12-7-runtime-supervision-mobile.png` : Quarantine **fixture**, mobile.
- `C:\Users\zhounsah\AppData\Local\KermariaVPN\NightRuns\s12-7-real-engine-web.png` : capture runtime vide réelle et plan 503, sans interception.

## Reproduction

Depuis la racine du worktree :

```powershell
$env:Logging__LogLevel__Default = 'Warning'
dotnet run --project server/control-api/Kermaria.ControlApi.IntegrationTests -c Release
dotnet build server/control-api/Kermaria.ControlApi/Kermaria.ControlApi.csproj -c Release -warnaserror
$env:PYTHONUTF8 = '1'
python server/control-api/Kermaria.ControlApi.IntegrationTests/real_engine_plan.py
python server/control-api/Kermaria.ControlApi.IntegrationTests/real_engine_plan.py --browser
```

Pour répéter uniquement la recette avec les binaires déjà construits du
worktree, ajouter explicitement `--prebuilt` à l'une des deux commandes.
Ce mode refuse des exécutables absents et consigne leurs SHA-256 ; il
n'effectue ni build ni vérification automatique de provenance source.

Les binaires Rust et temporaires du banc réel sont désormais écrits dans
`server/control-api/.artifacts/authority-wsl`, ignoré par Git, pour respecter
l'interdiction d'écriture dans `crates/kvp-server/**`. Le cache Cargo existant
est réutilisé ; aucun contournement d'un refus plateforme n'est nécessaire.

Dans `server/web`, après `npm ci` :

```powershell
npm test
npm run build
$env:KVP_PLAYWRIGHT_MODULE = 'C:\chemin\existant\playwright-core\index.mjs'
$env:KVP_BROWSER_EXE = 'C:\chemin\existant\chrome-headless-shell.exe'
node --test --test-concurrency=1 tests/provider-runtime.browser.test.mjs tests/provider-plan.browser.test.mjs tests/provider-connect.browser.test.mjs
```

Le plugin Browser et sa compétence ne sont pas disponibles dans cette session
(`Browser plugin not available`) : Playwright/Chromium déjà installés ont été
utilisés, sans ajout de dépendance navigateur. Les captures peuvent être
reproduites avec le préfixe absolu hors dépôt `KVP_RUNTIME_SCREENSHOT`.

## État de remise et intégration

Ce lot reste limité à `server/control-api/**` et `server/web/**` (vrai chemin
du Web Admin ; aucun `web/admin` dans cette base). Aucun fichier sous
`crates/kvp-server/**`, aucune VM, production HOME.BZH, hyperviseur global,
configuration réseau OS, PKI système ou campagne 10E n'est modifié.
Le pilote n'est pas intégré par cette mission indépendante. Une relecture
après les tests confirme son HEAD `932b2ded9a1873d5d2ded2206348d8b3e5b80a6c`
et son arbre propre.

Le responsable d'intégration pourra reprendre ce bilan dans
`backlog/LOTS_CODEX.md`, `docs/ETAT_IMPLEMENTATION.md` et
`docs/SPRINT12_5_12_7_RESULTATS.md` : **supervision API/Web développée ; build et
tests à distinguer par provenance ; aucun GO produit, aucune activation,
propriété OS globale ou connexion de provider démontrée par ce lot**.
Ces documents globaux restent hors du périmètre d'écriture de cette remise.
