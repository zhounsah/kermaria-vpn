[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$EvidenceDirectory,
    [ValidatePattern('^1\.0\.[0-9]{2,3}$')][string]$Version = '1.0.51',
    [switch]$StartConfirmedTarget
)
$ErrorActionPreference = 'Stop'
$record = Get-Content -LiteralPath (Join-Path $EvidenceDirectory "upgrade-Server-$Version.json") -Raw | ConvertFrom-Json
if ($record.exitCode -ne 0 -or $record.installedVersion -ne $Version -or
    -not $record.receiptStillBound -or $record.archivedReceiptSha256 -cne $record.receiptBeforeSha256) {
    throw 'Commit MSI et archive du reçu original non attestés.'
}
$credential = Import-Clixml -LiteralPath (Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'KermariaQualification-SSL-P0/ProductAdmin.cred.xml')
if ($credential -isnot [pscredential] -or $credential.UserName -cne 'p0admin') {
    throw 'Identité de console P0 non reconnue.'
}
$proofRequest = @{ credential = $credential; version = $Version; revision = [string]$record.receiptRevision
    policy = $record.receiptPolicySha256; startConfirmedTarget = $StartConfirmedTarget.IsPresent }
$probe = {
    param($request)
    $ErrorActionPreference = 'Stop'
    $registered = @(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue |
        Where-Object { $_.Publisher -eq 'Kermaria' -and $_.DisplayName -eq 'Kermaria VPN Server' })
    if ($registered.Count -ne 1 -or $registered[0].DisplayVersion -cne $request.version) {
        throw 'Version serveur P0 différente.'
    }
    $service = 'KermariaVpnServerManagement'
    if ((Get-Service $service).Status -eq 'Stopped') { Start-Service $service }
    $origin = 'http://127.0.0.1:19149'
    $headers = @{ Origin = $origin }
    function Wait-ForConsole {
        for ($i = 0; $i -lt 15; $i++) {
            try {
                if ((Invoke-RestMethod "$origin/api/v1/product" -TimeoutSec 3).administratorConfigured) { return }
            } catch [Net.WebException] { }
            Start-Sleep -Seconds 2
        }
        throw 'Console P0 non disponible après démarrage.'
    }
    function Wait-ForRights([bool]$allowStart) {
        Wait-ForConsole
        $body = @{ username = $request.credential.UserName
            password = $request.credential.GetNetworkCredential().Password } | ConvertTo-Json -Compress
        try {
            $login = @{ Uri = "$origin/api/v1/admin/login"; Method='Post'; Headers=$headers
                ContentType='application/json'; Body=$body; SessionVariable='current'; TimeoutSec=10 }
            $null = Invoke-RestMethod @login
        } finally { $body = $null; $login = $null }
        try {
            $application = $null
            $read = @{ Uri = "$origin/api/v1/local-hub-accounts/ssl-p0-org/ssl-p0-hub/application"
                Headers=$headers; WebSession=$current; TimeoutSec=10 }
            $startResult = $null
            for ($i = 0; $i -lt 48; $i++) {
                $application = Invoke-RestMethod @read
                if ($application.state -eq 'applied') { break }
                if ($i -eq 24 -and $allowStart -and (Get-Service KermariaVpnServerEngine).Status -eq 'Stopped') {
                    $action = @{ Uri = "$origin/api/v1/engine-setup/provision/start"; Method='Post'; Headers=$headers
                        WebSession=$current; ContentType='application/json'; TimeoutSec=60
                        Body=(@{ reason = 'SSL P0 qualification, start confirmed signed target after MSI observation' } | ConvertTo-Json -Compress) }
                    try {
                        $startResult = Invoke-RestMethod @action | Select-Object ok,operationId,engineVerified,reason
                    } catch [Net.WebException] {
                        $code = $null
                        if ($_.Exception.Response) { $code = [int]$_.Exception.Response.StatusCode }
                        $startResult = [pscustomobject]@{ ok=$false; httpStatus=$code }
                    }
                }
                Start-Sleep -Seconds 3
            }
            $observation = $application | Select-Object state,reason,policyRevision,policySha256,observationState
            $observation | Add-Member -NotePropertyName requestedStart -NotePropertyValue $startResult
            $observation
        } finally {
            $logout = @{ Uri="$origin/api/v1/admin/logout"; Method='Post'; Headers=$headers
                WebSession=$current; TimeoutSec=5; ErrorAction='SilentlyContinue' }
            $null = Invoke-RestMethod @logout
        }
    }
    $first = Wait-ForRights $request.startConfirmedTarget
    $path = 'C:\ProgramData\KermariaVPN\Server\confirmed-rights-application.json'
    function Wait-ForReceiptOutcome {
        $outcome = $null
        for ($i = 0; $i -lt 26; $i++) {
            $outcome = (Get-Content -LiteralPath $path -Raw | ConvertFrom-Json).outcome
            if ($outcome -eq 'applied') { break }
            Start-Sleep -Seconds 3
        }
        return $outcome
    }
    $firstOutcome = $null
    if ($first.state -eq 'applied') { $firstOutcome = Wait-ForReceiptOutcome }
    $firstDigest = (Get-FileHash -LiteralPath $path).Hash
    $restarted = $null
    if ($firstOutcome -eq 'applied' -and $first.policyRevision -eq $request.revision -and
        $first.policySha256 -ceq $request.policy) {
        Restart-Service $service
        $restarted = Wait-ForRights $false
    }
    [pscustomobject]@{
        computer = $env:COMPUTERNAME; utc = [DateTimeOffset]::UtcNow.ToString('o')
        version = $request.version; initial = $first; afterManagementRestart = $restarted
        receiptBeforeManagementRestart = $firstDigest; priorReceiptOutcome = $firstOutcome
        receiptAfterManagementRestart = (Get-FileHash -LiteralPath $path).Hash
        receiptOutcome = (Get-Content -LiteralPath $path -Raw | ConvertFrom-Json).outcome
        engineState = (Get-Service KermariaVpnServerEngine).Status.ToString()
    }
}
$observation = & (Join-Path $PSScriptRoot 'Invoke-P0Guest.ps1') -Role Server -EvidenceDirectory $EvidenceDirectory -ArgumentList $proofRequest -ScriptBlock $probe
$observation | ConvertTo-Json -Depth 7 | Set-Content -LiteralPath (Join-Path $EvidenceDirectory "rights-after-$Version.json") -Encoding utf8
$observation | ConvertTo-Json -Depth 7
if ($observation.initial.state -ne 'applied' -or $observation.initial.policyRevision -ne $proofRequest.revision -or
    $observation.initial.policySha256 -cne $proofRequest.policy -or $observation.afterManagementRestart.state -ne 'applied' -or
    $observation.afterManagementRestart.policyRevision -ne $proofRequest.revision -or
    $observation.afterManagementRestart.policySha256 -cne $proofRequest.policy -or
    $observation.priorReceiptOutcome -ne 'applied' -or $observation.receiptOutcome -ne 'applied' -or
    $observation.receiptBeforeManagementRestart -cne $observation.receiptAfterManagementRestart) {
    throw 'Application de la révision ou reprise idempotente non confirmée.'
}
