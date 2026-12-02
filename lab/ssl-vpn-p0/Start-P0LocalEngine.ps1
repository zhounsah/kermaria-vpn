[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$EvidenceDirectory,
    [ValidateSet('Engine','Password','Publish','Export')][string]$Action = 'Engine'
)
$ErrorActionPreference = 'Stop'
$root = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'KermariaQualification-SSL-P0'
$credential = Import-Clixml -LiteralPath (Join-Path $root 'ProductAdmin.cred.xml')
if ($credential -isnot [pscredential] -or $credential.UserName -cne 'p0admin') {
    throw 'Identité de console P0 non reconnue.'
}
$pki = Get-Content -LiteralPath (Join-Path $EvidenceDirectory 'pki-server-observation.json') -Raw | ConvertFrom-Json
if ($pki.guest -cne 'KVP-P0-SERVER' -or $pki.serverSha256 -notmatch '^[0-9A-F]{64}$') {
    throw 'Attestation PKI de banc non reconnue.'
}
$account = $null
if ($Action -in @('Password','Publish')) {
    $accountPath = Join-Path $root 'ProductPassword.cred.xml'
    if (-not (Get-Acl -LiteralPath $root).AreAccessRulesProtected) { throw 'Stockage DPAPI non protégé.' }
    if (-not (Test-Path -LiteralPath $accountPath)) {
        $secret = 'Bi1' + [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(20))
        [pscredential]::new('p0user', (ConvertTo-SecureString $secret -AsPlainText -Force)) |
            Export-Clixml -LiteralPath $accountPath -NoClobber
        $secret = $null
    }
    $account = Import-Clixml -LiteralPath $accountPath
    if ($account -isnot [pscredential] -or $account.UserName -cne 'p0user') { throw 'Compte local P0 non reconnu.' }
}
$request = @{credential = $credential; serverPin = $pki.serverSha256; action = $Action; account = $account}
$result = & (Join-Path $PSScriptRoot 'Invoke-P0Guest.ps1') -Role Server -EvidenceDirectory $EvidenceDirectory -ArgumentList $request -ScriptBlock {
    param($request)
    $ErrorActionPreference = 'Stop'
    $origin = 'http://127.0.0.1:19149'
    $headers = @{ Origin=$origin; 'X-Change-Reason'='Recette SSL P0 Windows'; 'X-Change-Reason-Encoding'='uri-component' }
    $product = Invoke-RestMethod -Uri "$origin/api/v1/product" -TimeoutSec 10
    if (-not $product.administratorConfigured -or $product.authenticationMode -ne 'password') {
        throw 'Première configuration par assistant non confirmée.'
    }
    $login = @{
        username = $request.credential.UserName
        password = $request.credential.GetNetworkCredential().Password
    } | ConvertTo-Json -Compress
    try {
        $authentication = Invoke-RestMethod -Uri "$origin/api/v1/admin/login" -Method Post -Headers $headers `
            -ContentType 'application/json' -Body $login -SessionVariable p0Session -TimeoutSec 10
    } finally { $login = $null }
    if (-not $authentication.authenticated) { throw 'Session de console non confirmée.' }

    function Invoke-Console($method, $path, $value = $null, $additional = @{}) {
        $params = @{
            Uri = "$origin$path"; Method = $method; TimeoutSec = 80; WebSession = $p0Session
            Headers = $headers + $additional; ErrorAction = 'Stop'
        }
        if ($null -ne $value) {
            $params.ContentType = 'application/json'
            $params.Body = $value | ConvertTo-Json -Depth 30 -Compress
        }
        try { Invoke-RestMethod @params } catch {
            $status = [int]$_.Exception.Response.StatusCode
            $code = $null
            $failure = $_
            try { $code = ($failure.ErrorDetails.Message | ConvertFrom-Json).error } catch { }
            if (-not $code -and $failure.Exception.Response -is [Net.HttpWebResponse]) {
                try {
                    $reader = [IO.StreamReader]::new($failure.Exception.Response.GetResponseStream())
                    try {
                        $body = $reader.ReadToEnd() | ConvertFrom-Json
                        $code = if ($body.error) { $body.error } else { $body.reason }
                    } finally { $reader.Dispose() }
                } catch { }
            }
            if ($code -notmatch '^[a-z0-9_-]{1,120}$') { $code = 'code_indisponible' }
            throw "$method $path HTTP $status ($code)"
        }
    }
    try {
        $configuration = Invoke-Console Get '/api/v1/configuration'
        $org = 'ssl-p0-org'
        $hub = 'ssl-p0-hub'
        if ($request.action -ne 'Export' -and @($configuration.organizations).Count -eq 0 -and @($configuration.hubs).Count -eq 0) {
            $expected = $configuration.revision
            $configuration.PSObject.Properties.Remove('dataConfigured')
            $configuration.organizations = @(@{id=$org; name='SSL P0 qualification'})
            $configuration.hubs = @(@{id=$hub; name='SSL P0'; organizationId=$org; layer='client_selected'})
            $configuration = Invoke-Console Put '/api/v1/configuration' $configuration @{
                'If-Match' = [string]$expected; 'Idempotency-Key' = [guid]::NewGuid().ToString()
            }
        }
        if (@($configuration.organizations).Count -ne 1 -or $configuration.organizations[0].id -cne $org -or
            @($configuration.hubs).Count -ne 1 -or $configuration.hubs[0].id -cne $hub -or
            $configuration.hubs[0].organizationId -cne $org) { throw 'Organisation ou hub hors du profil de recette.' }
        Write-Output ([pscustomobject]@{step='Hub'; computer=$env:COMPUTERNAME; organization=$org; hub=$hub
            revision=$configuration.revision; confirmed=$true})

        if ($request.action -in @('Password','Publish','Export')) {
            $networkPath = "/api/v1/policy-authoring/local-network/$org/$hub"
            $network = Invoke-Console Get $networkPath
            if ($request.action -ne 'Export' -and $null -eq $network.vlanId) {
                $network = Invoke-Console Put $networkPath @{
                    expectedRevision = [string]$network.revision; vlanId = 61; defaultGroupId = $null
                    applyNewAccounts = $false; createSegment = $true
                }
            }
            if ($network.vlanId -ne 61 -or -not $network.createSegment) { throw 'Réseau du compte de recette divergent.' }
            $accountsPath = "/api/v1/local-hub-accounts/$org/$hub"
            $known = Invoke-Console Get $accountsPath
            if ($request.action -ne 'Export' -and @($known.accounts).Count -eq 0 -and @($known.groups).Count -eq 0) {
                $input = @{
                    username = $request.account.UserName; enabled = $true; groupIds = @()
                    allowModes = @('l2'); denyModes = @()
                    password = $request.account.GetNetworkCredential().Password
                }
                try {
                    $known = Invoke-Console Put $accountsPath @{groups=@();accounts=@($input)} @{
                        'If-Match' = [string]$known.revision
                    }
                } finally { $input.password = $null }
            }
            if (@($known.accounts).Count -ne 1 -or $known.accounts[0].username -cne 'p0user' -or
                -not $known.accounts[0].enabled -or @($known.accounts[0].allowModes).Count -ne 1 -or
                $known.accounts[0].allowModes[0] -cne 'l2' -or $known.accounts[0].authenticationType) {
                throw 'État du compte Password différent.'
            }
            $application = Invoke-Console Get ($accountsPath + '/application')
            Write-Output ([pscustomobject]@{step='Password'; computer=$env:COMPUTERNAME; hub=$hub
                enabled=$true; mode='l2'; accountRevision=$known.revision; configuredVlan=$network.vlanId
                applicationState=$application.state; applicationReason=$application.reason
                observedPolicyRevision=$application.policyRevision})
            if ($request.action -eq 'Password') { return }
            if ((Invoke-Console Get '/api/v1/engine-setup/provision/info').serviceState -ne 'Running') {
                throw 'Moteur de recette arrêté.'
            }
            if ($application.state -ne 'applied') {
                if ($request.action -eq 'Export') { throw "L’export exige des droits déjà observés dans le moteur." }
                if ((Invoke-Console Get '/api/v1/engine-setup/policy/recovery').manualReviewRequired) {
                    throw 'Revue manuelle de la transition requise.'
                }
                $preview = Invoke-Console Post '/api/v1/policy-authoring/local-rights/prepare-current' @{
                    organizationId = $org; hubId = $hub; accountRevision = [string]$known.revision
                }
                $subject = $known.accounts[0].subjectId
                if ($preview.hubId -cne $hub -or $preview.accountRevision -ne $known.revision -or
                    @($preview.blockers).Count -or $preview.bridgeChanged -or $preview.renewalReviewedHubs -or
                    @($preview.changes).Count -ne 1 -or $preview.changes[0].subjectId -cne $subject -or
                    @($preview.changes[0].previousModes).Count -or @($preview.changes[0].nextModes).Count -ne 1 -or
                    $preview.changes[0].nextModes[0] -cne 'l2' -or
                    $preview.createdLocalVlan -ne 61 -or @($preview.removedRules).Count -or @($preview.addedRules).Count -or
                    @($preview.addedBindings | Where-Object subjectId -CNE $subject).Count -or
                    $preview.review.confirmationSha256 -notmatch '^[a-f0-9]{64}$') {
                    throw 'La revue ne couvre pas exclusivement le compte et le VLAN P0.'
                }
                $publication = Invoke-Console Post '/api/v1/policy-authoring/local-rights/confirm' @{
                    confirmationSha256 = $preview.review.confirmationSha256; applyToEngine = $true
                }
                if ($publication.policySha256 -cne $preview.review.policySha256) {
                    throw 'Politique publiée différente de la revue P0.'
                }
                for ($i = 0; $i -lt 20; $i++) {
                    $application = Invoke-Console Get ($accountsPath + '/application')
                    if ($application.state -eq 'applied') { break }
                    Start-Sleep -Seconds 2
                }
            }
            if ($application.state -ne 'applied' -or $application.desiredRevision -ne $known.revision) {
                throw 'Droits du compte Password non confirmés par le moteur.'
            }
            $root = 'C:\ProgramData\KermariaSSL-P0-PKI\p0-root.der'
            $subjectId = [string]$known.accounts[0].subjectId
            if ([string]::IsNullOrWhiteSpace($subjectId)) { throw 'Identifiant de sujet Password absent.' }
            $subjectId = [Uri]::EscapeDataString($subjectId)
            $profile = Invoke-Console Post "/api/v1/hubs/$org/$hub/users/$subjectId/profile" @{
                mode='l2'; serverAddress='192.0.2.1'; serverName='vpn.ssl-p0.test'; adapterName='OpenVPN TAP-Windows6'
                rootCertificateDerBase64=[Convert]::ToBase64String([IO.File]::ReadAllBytes($root))
                revocationListUrl='http://192.0.2.1:8085/p0.crl'
            }
            if ($profile -is [string]) { $profile = $profile | ConvertFrom-Json }
            if ($profile.Mode -cne 'ACTIVE_CANDIDATE' -or @($profile.Profiles).Count -ne 1 -or
                $profile.Profiles[0].Authentication -cne 'DirectoryPassword' -or -not $profile.Profiles[0].EthernetDhcp) {
                throw 'Profil exporté différent du profil SSL P0 L2.'
            }
            $revision = [string]$application.policyRevision
            if ($revision -notmatch '^[1-9][0-9]{0,8}$') { throw 'Révision moteur invalide.' }
            $destination = "C:\Kermaria-P0-Staging\ssl-p0-l2-r$revision.json"
            [IO.File]::WriteAllText($destination, ($profile | ConvertTo-Json -Depth 20), [Text.UTF8Encoding]::new($false))
            Write-Output ([pscustomobject]@{step='L2Profile'; computer=$env:COMPUTERNAME; profileFile=$destination
                profileSha256=(Get-FileHash -LiteralPath $destination).Hash; mode='l2'
                observedRevision=$application.policyRevision; observedPolicy=$application.policySha256})
            return
        }

        $cert = Invoke-Console Post '/api/v1/engine-setup/server-certificates/select' @{
            sha256 = $request.serverPin.ToLowerInvariant()
        }
        if (-not $cert.available -or -not $cert.certificatePath -or $cert.activated -ne $false) {
            throw 'Sélection du certificat serveur non confirmée.'
        }
        $info = Invoke-Console Get '/api/v1/engine-setup/provision/info'
        if ($info.serviceInstalled) { throw 'Moteur déjà présent. Relire la dernière tentative.' }
        $reason = $headers['X-Change-Reason']
        $revisionGuard = @{ 'If-Match' = [string]$configuration.revision }
        $prepared = Invoke-Console Post '/api/v1/engine-setup/provision/prepare' @{
            operationId = [guid]::NewGuid().ToString(); organizationId = $org; bindAddress = '192.0.2.1'
            port = 443; allowedPeers = @('192.0.2.2'); serverCertificatePath = $cert.certificatePath
            authenticationType = 'directory_broker'; managedProtection = 'initial_local'; reason = $reason
        } $revisionGuard
        if (-not $prepared.engineConfigPath -or $prepared.serviceInstalled -ne $false) {
            throw 'Préparation native du moteur non confirmée.'
        }
        $result = Invoke-Console Post '/api/v1/engine-setup/provision/install' @{
            engineConfigPath = $prepared.engineConfigPath; organizationId = $org; reason = $reason; startImmediately = $true
        } $revisionGuard
        $observed = Invoke-Console Get '/api/v1/engine-setup/provision/info'
        Write-Output ([pscustomobject]@{
            step='Engine'; computer=$env:COMPUTERNAME; organization=$org; bind='192.0.2.1:443'
            installState=$result.serviceState; engineVerified=$result.engineVerified; observedService=$observed.serviceState
            pkISelected=$cert.sha256; policy=$observed.policyStatus
        })
    } finally {
        try { $null = Invoke-Console Post '/api/v1/admin/logout' } catch { }
    }
}
$outputName = 'local-' + $Action.ToLowerInvariant() + '.json'
$result | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath (Join-Path $EvidenceDirectory $outputName) -Encoding utf8
$result | ConvertTo-Json -Depth 12
