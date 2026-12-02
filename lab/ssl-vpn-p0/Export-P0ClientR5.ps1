[CmdletBinding()]
param([Parameter(Mandatory)][string]$EvidenceDirectory)
$ErrorActionPreference = 'Stop'
$proof = Get-Content -LiteralPath (Join-Path $EvidenceDirectory 'p0-test-access-restored.json') -Raw | ConvertFrom-Json
if ($proof.computer -cne 'KVP-P0-SERVER' -or [string]$proof.policyRevision -cne '5' -or
    $proof.application -cne 'applied' -or $proof.policySha256 -notmatch '^[a-f0-9]{64}$') {
    throw 'Preuve de droits r5 invalide.'
}
$root = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'KermariaQualification-SSL-P0'
$credential = Import-Clixml -LiteralPath (Join-Path $root 'ProductAdmin.cred.xml')
if ($credential -isnot [pscredential] -or $credential.UserName -cne 'p0admin') { throw 'Compte console P0 inconnu.' }
$request = @{credential=$credential; policyHash=$proof.policySha256}
$result = & (Join-Path $PSScriptRoot 'Invoke-P0Guest.ps1') -Role Server -EvidenceDirectory $EvidenceDirectory -ArgumentList $request -ScriptBlock {
    param($request)
    $ErrorActionPreference = 'Stop'
    $origin = 'http://127.0.0.1:19149'
    $headers = @{Origin=$origin; 'X-Change-Reason'='Recette SSL P0 Windows'; 'X-Change-Reason-Encoding'='uri-component'}
    $login = @{username=$request.credential.UserName; password=$request.credential.GetNetworkCredential().Password} | ConvertTo-Json -Compress
    try { $auth = Invoke-RestMethod -Uri "$origin/api/v1/admin/login" -Method Post -Headers $headers -ContentType 'application/json' -Body $login -SessionVariable session -TimeoutSec 10 }
    finally { $login = $null }
    if (-not $auth.authenticated) { throw 'Session de console non confirmée.' }
    function Invoke-Console($method, $path, $value = $null) {
        $p = @{Uri="$origin$path"; Method=$method; Headers=$headers; WebSession=$session; TimeoutSec=80; ErrorAction='Stop'}
        if ($null -ne $value) { $p.ContentType='application/json'; $p.Body=$value | ConvertTo-Json -Depth 20 -Compress }
        try { Invoke-RestMethod @p } catch {
            $code = 'code_indisponible'; $status = [int]$_.Exception.Response.StatusCode
            try { $v = ($_.ErrorDetails.Message | ConvertFrom-Json).error; if ($v -match '^[a-z0-9_-]{1,120}$') { $code=$v } } catch { }
            throw "$method $path HTTP $status ($code)"
        }
    }
    try {
        $org='ssl-p0-org'; $hub='ssl-p0-hub'
        $accountsPath="/api/v1/local-hub-accounts/$org/$hub"
        $accounts=Invoke-Console Get $accountsPath
        $matches=@($accounts.accounts | Where-Object { $_.username -ceq 'p0user' })
        $application=Invoke-Console Get ($accountsPath + '/application')
        if ($matches.Count -ne 1 -or -not $matches[0].enabled -or @($matches[0].allowModes).Count -ne 1 -or
            $matches[0].allowModes[0] -cne 'l2' -or $application.state -cne 'applied' -or
            [string]$application.policyRevision -cne '5' -or $application.policySha256 -cne $request.policyHash -or
            [string]$application.desiredRevision -cne [string]$accounts.revision) { throw 'Droits r5 courants non confirmés.' }
        $id=[string]$matches[0].subjectId
        if ([string]::IsNullOrWhiteSpace($id)) { throw 'Sujet Password absent.' }
        $dest='C:\Kermaria-P0-Staging\ssl-p0-l2-r5.json'
        if (Test-Path -LiteralPath $dest) { throw 'Le fichier de destination r5 existe déjà.' }
        $root='C:\ProgramData\KermariaSSL-P0-PKI\p0-root.der'
        $profile=Invoke-Console Post "/api/v1/hubs/$org/$hub/users/$([Uri]::EscapeDataString($id))/profile" @{
            mode='l2'; serverAddress='192.0.2.1'; serverName='vpn.ssl-p0.test'; adapterName='OpenVPN TAP-Windows6'
            rootCertificateDerBase64=[Convert]::ToBase64String([IO.File]::ReadAllBytes($root))
            revocationListUrl='http://192.0.2.1:8085/p0.crl'
        }
        if ($profile -is [string]) { $profile=$profile | ConvertFrom-Json }
        if ($profile.Mode -cne 'ACTIVE_CANDIDATE' -or @($profile.Profiles).Count -ne 1 -or
            $profile.Profiles[0].Authentication -cne 'DirectoryPassword' -or -not $profile.Profiles[0].EthernetDhcp -or
            [string]$profile.Profiles[0].Revision -cne '5' -or $profile.Profiles[0].Organization -cne $org -or
            $profile.Profiles[0].Hub -cne $hub) { throw 'Profil exporté différent de la portée P0 r5.' }
        $after=Invoke-Console Get ($accountsPath + '/application')
        if ($after.state -cne 'applied' -or [string]$after.policyRevision -cne '5' -or $after.policySha256 -cne $request.policyHash) {
            throw 'Droits modifiés pendant export.'
        }
        $bytes=[Text.UTF8Encoding]::new($false).GetBytes(($profile | ConvertTo-Json -Depth 20))
        $file=[IO.FileStream]::new($dest,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None,4096,[IO.FileOptions]::WriteThrough)
        try { $file.Write($bytes,0,$bytes.Length); $file.Flush($true) } finally { $file.Dispose() }
        [pscustomobject]@{step='L2Profile'; computer=$env:COMPUTERNAME; profileFile=$dest; profileSha256=(Get-FileHash -LiteralPath $dest).Hash; mode='l2'; observedRevision='5'; observedPolicy=$after.policySha256}
    } finally { try { $null=Invoke-Console Post '/api/v1/admin/logout' } catch { } }
}
$result | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $EvidenceDirectory 'local-export.json') -Encoding utf8
$result | ConvertTo-Json -Depth 8
