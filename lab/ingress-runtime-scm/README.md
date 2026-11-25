# Recette du frontal TCP sous SCM dans l’invité Speed8

Ce banc `LAB_ONLY` lance le véritable hôte de frontal sous LocalSystem dans l’invité Windows isolé. Le runner vérifie le PID du service auprès de SCM et utilise le lecteur de pipe du produit. Une source d’observation HMAC de test déclare un backend d’écho en boucle locale. Le résultat qualifie le service du frontal, son pipe et le transfert TCP vers cette fixture. La signature, le MSI, l’enregistrement administratif et le trafic VPN suivent leurs recettes propres.

Le lanceur est réservé à l’invité Windows client de `KVP-SPEED8`. Il vérifie l’identité de l’hyperviseur, la présence d’un point de contrôle, l’état initial `Off`, l’unique carte sur le commutateur privé et l’identité SMBIOS de l’invité. Il réutilise un identifiant invité protégé fourni par l’opérateur. Le service et la tâche de test ont un cycle de vie délimité. Le lanceur tente l’arrêt normal de l’invité même après un échec et reporte le résultat de cette vérification. Les dossiers isolés servent à conserver le diagnostic jusqu’au nettoyage.

Publier l’hôte et le runner en Release autonome `win-x64`. Préparer une archive ZIP contenant les deux exécutables aux chemins suivants.

- `host/Kermaria.ServerProduction.Host.exe`
- `runner/IngressRuntimeScmLab.exe`

```powershell
$sortie = Join-Path (Get-Location).Path (".tmp/ingress-scm-" + [guid]::NewGuid().ToString("N"))
dotnet publish server/production-edition/Host/ProductionHost.csproj -c Release -r win-x64 --self-contained -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:DebugType=None -o (Join-Path $sortie "host")
dotnet publish lab/ingress-runtime-scm/IngressRuntimeScmLab.csproj -c Release -r win-x64 --self-contained -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:DebugType=None -o (Join-Path $sortie "runner")
```

Calculer le SHA-256 de l’archive, puis exécuter `Invoke-Speed8IngressScmLab.ps1` avec `FixtureZip`, `FixtureSha256`, un nouvel UUID `FixtureId`, `CredentialPath` et un `ReportPath` inédit. Le lanceur vérifie l’empreinte sur le poste, l’hyperviseur et l’invité. Il relance uniquement les connexions PowerShell Direct dont l’erreur indique une attente transitoire du démarrage.

Le rapport `SUCCESS` requiert la fin de la tâche et le résultat `passed` du runner, la suppression vérifiée du service de fixture, la suppression de la tâche et la vérification de l’état final `Off`. Comparer aussi les relevés `initial`, `transmitting` et `closed`. Ils lient le digest de configuration à la révision dynamique lue et au compteur réel pendant le transfert puis après fermeture.
