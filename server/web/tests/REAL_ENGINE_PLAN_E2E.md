# Traversée réelle de planification — LAB_ONLY

Ce test opt-in lance sur loopback le moteur et la sonde QUIC Rust réels, l'API .NET réelle, Vite et Chromium via Playwright. Aucune requête API n'est interceptée ni simulée. Il sélectionne une session authentifiée par la sonde, confirme les droits L3 de sa politique signée éphémère, soumet explicitement la cible et vérifie deux refus 503 dans l'interface et dans l'audit. Le test vérifie aussi le refus RBAC de l'auditeur, l'absence de CSRF, une origine interdite, le rejeu identique et le conflit sur rejeu divergent. L'inventaire ne doit pas afficher de provider connecté.

Prérequis sur le banc Windows : WSL `Ubuntu-26.04`, cache Cargo disponible hors ligne, Rust et Python 3 WSL avec prise en charge pidfd, Python Windows avec `cryptography`, .NET 10, Node 24, dépendances Web installées par `npm ci`, module Playwright et Chromium disponibles localement. Le build Rust `--locked --offline` utilise un répertoire de compilation propre au worktree. Le certificat d'autorité loopback, la politique, les certificats clients et les jetons sont éphémères ; ils ne doivent pas être consignés. Aucune modification d'une autorité de certification de machine n'est nécessaire.

Depuis la racine du worktree, en PowerShell, adapter les deux chemins à l'installation locale :

```powershell
$env:KVP_PLAYWRIGHT_MODULE = 'C:\chemin\vers\playwright\index.mjs'
$env:KVP_BROWSER_EXE = 'C:\chemin\vers\chrome-headless-shell.exe'
$env:PYTHONUTF8 = '1'
python server/control-api/Kermaria.ControlApi.IntegrationTests/real_engine_plan.py --browser
python server/control-api/Kermaria.ControlApi.IntegrationTests/test_windows_job.py
python server/control-api/Kermaria.ControlApi.IntegrationTests/test_real_engine_plan_correlation.py
```

`KVP_BROWSER_EXE` peut être omis si le navigateur installé est trouvé par Playwright. En absence de dépendance, le test échoue explicitement. Le lancement autonome du script JavaScript est interdit : un Job Object Windows isole d'abord le processus, ses descendants et les nettoie à la fermeture ; l'expiration est bornée et vérifiée. Le moteur et la sonde sont supervisés par le banc pidfd existant, avec arrêt et récolte vérifiés. Aucun signal n'est envoyé à un PID Linux nu. Une capture facultative peut être enregistrée hors dépôt via `KVP_E2E_SCREENSHOT`.

Les deux événements moteur `provider_plan` 503 sont associés aux deux résultats d’audit API par égalité exacte de `correlation_id` / `CorrelationId`, avec deux identifiants `[0-9a-f]{32}` distincts, exactement deux événements et concordance d’organisation et de statut. Le script navigateur associe aussi les réponses HTTP `X-Correlation-ID` aux intentions/reprises et résultats d’audit par ces identifiants. Le même `Idempotency-Key` est repris, mais chaque tentative reçoit un nouvel identifiant généré par l’API. L’ordre et les horodatages ne participent plus à la preuve de corrélation. Voir le [contrat et les limites JSON](../../control-api/PROVIDER_PLAN_CONTRACT.md). La session QUIC de la sonde est une session de test effective, pas une connexion du provider planifié. Aucune route ni règle DNS OS n'est créée ; l'absence d'autorité OS complète explique le 503.

Les formulaires provider utilisent une liste de caractères compatible avec les expressions régulières HTML modernes. Le test simulé de connexion et le parcours réel de planification vérifient la validation native des caractères autorisés et interdits ; le parcours réel échoue sur toute erreur console inattendue.
