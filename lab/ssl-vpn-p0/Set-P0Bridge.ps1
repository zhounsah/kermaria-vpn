[CmdletBinding()]
param([Parameter(Mandatory)][string]$EvidenceDirectory,[switch]$ResumePublished,[switch]$AfterMaintenance)
$ErrorActionPreference = 'Stop'
$credential = Import-Clixml -LiteralPath (Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'KermariaQualification-SSL-P0/ProductAdmin.cred.xml')
if ($credential -isnot [pscredential] -or $credential.UserName -cne 'p0admin') { throw 'Compte console P0 inconnu.' }
$previous = $null
if ($ResumePublished) {
    $previous = Get-Content -LiteralPath (Join-Path $EvidenceDirectory 'bridge-l2.json') -Raw | ConvertFrom-Json
    if ($previous.computer -cne 'KVP-P0-SERVER' -or $previous.revision -ne 3 -or $previous.vlan -ne 61 -or
        $previous.policy -notmatch '^[a-f0-9]{64}$' -or $previous.observed) { throw 'Preuve de publication du pont différente.' }
}
if ($AfterMaintenance) {
    $msi = Get-Content -LiteralPath (Join-Path $EvidenceDirectory 'upgrade-Server-1.0.54.json') -Raw | ConvertFrom-Json
    if (-not $ResumePublished -or $msi.computer -cne 'KVP-P0-SERVER' -or $msi.exitCode -ne 0 -or
        $msi.installed -ne '1.0.54' -or $msi.receiptBefore -cne $msi.receiptAfter) { throw 'Maintenance 1.0.54 non attestée.' }
}
$request = @{ credential=$credential; previous=$previous; afterMaintenance=$AfterMaintenance.IsPresent }
$result = & (Join-Path $PSScriptRoot 'Invoke-P0Guest.ps1') -Role Server -EvidenceDirectory $EvidenceDirectory -ArgumentList $request -ScriptBlock {
    param($request)
    $ErrorActionPreference = 'Stop'
    $org = 'ssl-p0-org'
    $hub = 'ssl-p0-hub'
    $origin = 'http://127.0.0.1:19149'
    $lan = @(Get-NetIPAddress -IPAddress '198.51.100.1' -AddressFamily IPv4)
    if ($lan.Count -ne 1 -or $lan[0].PrefixLength -ne 24) { throw 'Interface LAN privée non reconnue.' }
    $adapter = Get-NetAdapter -InterfaceIndex $lan[0].InterfaceIndex
    $interface = ([guid]$adapter.InterfaceGuid).ToString('D').ToLowerInvariant()
    $capture = Join-Path $env:SystemRoot 'System32\Npcap\wpcap.dll'
    $signature = Get-AuthenticodeSignature -LiteralPath $capture
    if ($adapter.Status -ne 'Up' -or $signature.Status -ne 'Valid' -or (Get-Service npcap).Status -ne 'Running') {
        throw 'Interface LAN ou capture Ethernet indisponible.'
    }
    if ($request.afterMaintenance -and (Get-Service KermariaVpnServerManagement).Status -eq 'Stopped') {
        Start-Service KermariaVpnServerManagement
    }
    $headers = @{ Origin=$origin; 'X-Change-Reason'='Recette%20P0%20pont%20Ethernet%20Access%20VLAN%2061'; 'X-Change-Reason-Encoding'='uri-component' }
    $body = @{ username=$request.credential.UserName; password=$request.credential.GetNetworkCredential().Password } | ConvertTo-Json -Compress
    try {
        $authentication = Invoke-RestMethod -Uri "$origin/api/v1/admin/login" -Method Post -Headers $headers -ContentType 'application/json' -Body $body -SessionVariable webSession -TimeoutSec 10
    } finally { $body = $null }
    if (-not $authentication.authenticated) { throw 'Authentification de recette refusée.' }
    function Invoke-P0Api([string]$method,[string]$path,$data = $null) {
        $request = @{ Uri="$origin$path"; Method=$method; Headers=$headers; WebSession=$webSession; TimeoutSec=80 }
        if ($null -ne $data) {
            $request.ContentType = 'application/json; charset=utf-8'
            $request.Body = $data | ConvertTo-Json -Depth 20 -Compress
        }
        try { Invoke-RestMethod @request } catch {
            $failure = $_
            $response = $failure.Exception.Response
            $status = [int]$response.StatusCode
            $diagnostic = $failure.ErrorDetails.Message
            if (-not $diagnostic -and $response -is [Net.HttpWebResponse]) {
                $reader = [IO.StreamReader]::new($response.GetResponseStream())
                try { $diagnostic = $reader.ReadToEnd() } finally { $reader.Dispose() }
            }
            $code = [regex]::Match([string]$diagnostic, '"(?:error|reason)"\s*:\s*"([a-z0-9_]{1,120})"').Groups[1].Value
            if ($status -eq 0) { throw "$method $path $($failure.Exception.GetType().Name) / $($failure.Exception.Status)" }
            throw "$method $path HTTP $status ($code)"
        }
    }
    function Invoke-P0EngineAction([string]$name,[string]$reason) {
        for ($i=0; $i -lt 12; $i++) {
            try { return (Invoke-P0Api Post "/api/v1/engine-setup/provision/$name" @{reason=$reason}) }
            catch {
                if ($_.Exception.Message -notmatch 'HTTP 409 \(operation_in_progress\)$' -or $i -eq 11) { throw }
                Start-Sleep -Seconds 4
            }
        }
    }
    try {
        $startResult = $null
        if ($request.previous) {
            $base = 'C:\ProgramData\KermariaVPN\Server'
            $receipt = Get-Content -LiteralPath (Join-Path $base 'confirmed-rights-application.json') -Raw | ConvertFrom-Json
            if ($receipt.revision -ne 3 -or $receipt.policySha256 -cne $request.previous.policy -or
                $receipt.organizationId -cne $org -or $receipt.authorityId -notmatch '^[a-z0-9_-]{1,48}$' -or
                $request.previous.interface -cne $interface -or
                (Invoke-P0Api Get '/api/v1/engine-setup/policy/recovery').manualReviewRequired) { throw 'Reprise de la publication non autorisée.' }
            $authorityId = $receipt.authorityId
            $publication = @{policySha256=$receipt.policySha256}
            $service = 'KermariaVpnServerEngine'
            function Read-CurrentResolution {
                $owner = (Get-Content -LiteralPath (Join-Path $base 'engine-provision\ownership.json') -Raw | ConvertFrom-Json).OperationId
                if ($owner -notmatch '^[a-f0-9]{32}$') { throw 'Identifiant moteur différent.' }
                $resolved = Join-Path $base "engine-provision\transition-$owner\resolved.json"
                if (Test-Path -LiteralPath $resolved) { Get-Content -LiteralPath $resolved -Raw | ConvertFrom-Json }
            }
            $current = Read-CurrentResolution
            if (-not $receipt.outcome -and $current.policyRevision -ne 3 -and (Get-Service $service).Status -eq 'Running') {
                $null = Invoke-P0EngineAction stop 'P0, arrêt ordonné avant reprise du pont signé'
            }
            $deadline = [DateTime]::UtcNow.AddMinutes(2)
            while ((Get-Service $service).Status -ne 'Running' -and [DateTime]::UtcNow -lt $deadline) {
                $current = Read-CurrentResolution
                if (($current.policyRevision -eq 3 -and $current.policySha256 -ceq $publication.policySha256) -or
                    ($request.afterMaintenance -and $receipt.outcome -ceq 'applied')) {
                    $startResult = Invoke-P0EngineAction start 'SSL P0 qualification, start confirmed bridge policy' |
                        Select-Object ok,operationId,engineVerified,reason
                    break
                }
                Start-Sleep -Seconds 4
            }
        } else {
            $options = Invoke-P0Api Get "/api/v1/hubs/$org/$hub/bridge-options"
            $segments = @($options.segments | Where-Object vlanId -eq 61)
            $interfaces = @($options.interfaces | Where-Object interfaceId -CEQ $interface)
            if ($options.organizationId -cne $org -or $options.hubId -cne $hub -or
                $options.policyRevision -ne '2' -or $options.policySha256 -cne '46aff1a3b8a087e29c726f5e220a350424a342e3ffcdc1d74dee1264f6d77688' -or
                $segments.Count -ne 1 -or @($segments[0].clients).Count -ne 1 -or $interfaces.Count -ne 1 -or
                @($options.existingBridges).Count) { throw 'Port VLAN 61, carte LAN ou politique de départ non confirmé.' }
            $preview = Invoke-P0Api Post '/api/v1/policy-authoring/local-rights/prepare-current' @{
                organizationId=$org; hubId=$hub; accountRevision=[string]$options.accountRevision
                expectedPolicySha256=$options.policySha256
                bridge=@{hubId=$hub; vlanId=61; interfaceId=$interface; acknowledgedNetworkConnection=$true
                    acknowledgedClientPorts=@($segments[0].clients | ForEach-Object {[uint32]$_.portId})}
            }
            if (-not $preview.bridgeChanged -or $preview.renewalReviewedHubs -or @($preview.changes).Count -or
                @($preview.blockers).Count -or @($preview.addedBindings).Count -or @($preview.addedRules).Count -or
                @($preview.removedRules).Count -or $preview.managedChanges.bindingsChanged -or
                $preview.managedChanges.bindingsRemoved -or $preview.managedChanges.vlanSegmentsChanged -or
                $preview.managedChanges.ipAclChanged -or $preview.review.revision -ne 3 -or
                $preview.review.authorityId -notmatch '^[a-z0-9_-]{1,48}$' -or $preview.review.policySha256 -notmatch '^[a-f0-9]{64}$' -or
                $preview.review.confirmationSha256 -notmatch '^[a-f0-9]{64}$') { throw 'La revue déborde du seul pont P0.' }
            $publication = Invoke-P0Api Post '/api/v1/policy-authoring/local-rights/confirm' @{
                confirmationSha256=$preview.review.confirmationSha256; applyToEngine=$true
            }
            if ($publication.policySha256 -cne $preview.review.policySha256) { throw 'Publication du pont divergente.' }
            $authorityId = $preview.review.authorityId
        }
        $policyPath = "/api/v1/policy-authoring/authorities/$authorityId/engine-policy"
        function Confirms-Policy($policy) {
            $policy.observationAvailable -and $policy.organizationId -ceq $org -and $policy.applicationState -ceq 'applied' -and
                $policy.policyRevision -eq '3' -and $policy.policySha256 -ceq $publication.policySha256
        }
        $deadline = [DateTime]::UtcNow.AddMinutes(3)
        $bridge = $null
        while ([DateTime]::UtcNow -lt $deadline) {
            $first = Invoke-P0Api Get $policyPath
            if (Confirms-Policy $first) {
                $ports = Invoke-P0Api Get '/api/v1/administration/ports'
                $row = @($ports.organizations | Where-Object {$_.organizationId -ceq $org -and $_.state -ceq 'observed'})
                $choice = @($row.data.bridges | Where-Object {$_.hubId -ceq $hub -and $_.interfaceId -ceq $interface -and
                    $_.vlanId -eq 61 -and -not $_.trunk})
                if ($ports.available -and $ports.source -ceq 'engine_status' -and $row.Count -eq 1 -and $choice.Count -eq 1 -and
                    (Confirms-Policy (Invoke-P0Api Get $policyPath))) {
                    $bridge = $choice[0]
                    break
                }
            }
            Start-Sleep -Seconds 4
        }
        [pscustomobject]@{
            computer=$env:COMPUTERNAME; utc=[DateTimeOffset]::UtcNow.ToString('o')
            npcap='1.90'; captureSignature=$signature.Status.ToString(); interface=$interface; vlan=61
            policy=$publication.policySha256; revision=3; observed=($null -ne $bridge)
            bridgeState=$bridge.state; counters=$bridge.counters; startResult=$startResult
        }
    } finally {
        try { $null = Invoke-P0Api Post '/api/v1/admin/logout' } catch { }
    }
}
$output = if ($AfterMaintenance) {'bridge-l2-1.0.54.json'} elseif ($ResumePublished) {'bridge-l2-resume.json'} else {'bridge-l2.json'}
$result | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $EvidenceDirectory $output) -Encoding utf8
$result | ConvertTo-Json -Depth 8
if (-not $result.observed -or $result.bridgeState -cne 'open' -or $result.counters.policyRevision -ne '3') {
    throw 'Ouverture du pont par le moteur non prouvée.'
}
