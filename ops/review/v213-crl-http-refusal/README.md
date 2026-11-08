# Refus de test HTTP V2-13

- Date locale de la session : 2026-11-08 (Europe/Paris ; heure exacte non fournie).
- Outil : `functions.exec` → `tools.exec_command`, PowerShell ; refus avant création du processus.
- Action prévue : configurer des variables pour le service CRL, le lancer en arrière-plan sur `127.0.0.1:38947`, vérifier une réponse 503 sur `/test-crl`, puis arrêter le processus créé. La commande regroupait aussi une mise à jour documentaire ; aucune partie n'a été exécutée.
- Motif visible exact : `rejected: blocked by policy`. Le retour d'outil a tronqué la représentation de la commande (`…1083 chars truncated…`) ; ce document ne prétend pas reproduire l'intégralité de ce retour.
- Commande transmise (chemins locaux et empreinte fictive, aucun secret) :

```powershell
$p='docs/V213_PKI_BOOTSTRAP.md'; $s=Get-Content $p -Raw; $s=$s.Replace('diffusion HTTP `GET /crl`', 'diffusion HTTP par défaut `GET /crl`').Replace('`Crl__RenewWarningHours` et `ASPNETCORE_URLS`','`Crl__RenewWarningHours`, `Crl__Route` et `ASPNETCORE_URLS`').Replace('Adresse et port sont configurables ; le chemin HTTP est actuellement fixe `/crl`.','Adresse, port et chemin HTTP sont configurables ; le chemin par défaut est `/crl`.'); Set-Content -Encoding utf8 $p $s
$env:Crl__Path=Join-Path (Get-Location) 'server/pki/CrlService/tests/bin/Release/net10.0/fixtures/missing.crl'
$env:Crl__IssuerCertificatePath=Join-Path (Get-Location) 'server/pki/CrlService/tests/bin/Release/net10.0/fixtures/issuer.der'
$env:Crl__IssuerSha256='0000000000000000000000000000000000000000000000000000000000000000'
$env:Crl__Route='/test-crl'
$env:ASPNETCORE_URLS='http://127.0.0.1:38947'
$process = Start-Process -FilePath dotnet -ArgumentList @('server/pki/CrlService/bin/Release/net10.0/CrlService.dll') -PassThru -WindowStyle Hidden
try { $result = $null; for ($i=0; $i -lt 30; $i++) { try { $result = Invoke-WebRequest -Uri 'http://127.0.0.1:38947/test-crl' -SkipHttpErrorCheck -TimeoutSec 1; break } catch { Start-Sleep -Milliseconds 150 } }; if ($null -eq $result -or $result.StatusCode -ne 503) { throw 'Test HTTP local non concluant' }; "PASS HTTP 503 route configurée sur loopback, PID $($process.Id)" } finally { if (!$process.HasExited) { Stop-Process -Id $process.Id }; $process.WaitForExit() }
```

Cette commande ou un équivalent ne doivent pas être rejoués, y compris par un autre canal. Un essai distinct antérieur communiqué par le sous-agent est une observation séparée, pas une levée de ce refus.
