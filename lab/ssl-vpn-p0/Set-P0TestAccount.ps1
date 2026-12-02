[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$EvidenceDirectory,
    [Parameter(Mandatory)][ValidateSet('Rotate','Revoke')][string]$Action
)
$ErrorActionPreference = 'Stop'
$directory = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'KermariaQualification-SSL-P0'
if (-not (Get-Acl -LiteralPath $directory).AreAccessRulesProtected) { throw 'Stockage DPAPI P0 non protégé.' }
$credential = Import-Clixml -LiteralPath (Join-Path $directory 'ProductAdmin.cred.xml')
if ($credential -isnot [pscredential] -or $credential.UserName -cne 'p0admin') { throw 'Compte console P0 inconnu.' }
$rotated = $null
if ($Action -eq 'Rotate') {
    $target = Join-Path $directory 'ProductPassword-Rotated.cred.xml'
    if (-not (Test-Path -LiteralPath $target)) {
        $entropy = [Security.Cryptography.RandomNumberGenerator]::GetBytes(24)
        try {
            $secret = ConvertTo-SecureString ('P0w-' + [Convert]::ToHexString($entropy)) -AsPlainText -Force
            [pscredential]::new('p0user',$secret) | Export-Clixml -LiteralPath $target -NoClobber
        } finally { [Array]::Clear($entropy,0,$entropy.Length) }
    }
    $rotated = Import-Clixml -LiteralPath $target
    if ($rotated -isnot [pscredential] -or $rotated.UserName -cne 'p0user') { throw 'Rotation P0 non reconnue.' }
}
$traffic = Get-Content -LiteralPath (Join-Path $EvidenceDirectory 'traffic-l2.json') -Raw | ConvertFrom-Json
if ($traffic.adapter.computer -cne 'KVP-P0-CLIENT' -or $traffic.clientToPeer.tcp -ne $true -or
    $traffic.peerToClient.pingReplies -lt 1 -or $traffic.clientToPeer.pingReplies -lt 1) { throw 'Trafic P0 de référence absent.' }
$request = @{credential=$credential; rotated=$rotated; action=$Action}
$proof = & (Join-Path $PSScriptRoot 'Invoke-P0Guest.ps1') -Role Server -EvidenceDirectory $EvidenceDirectory -ArgumentList $request -ScriptBlock {
    param($request)
    $ErrorActionPreference = 'Stop'
    $org='ssl-p0-org'
    $hub='ssl-p0-hub'
    $origin='http://127.0.0.1:19149'
    $headers=@{Origin=$origin;'X-Change-Reason'='Recette%20P0%20compte%20Password%20du%20hub%20isole';'X-Change-Reason-Encoding'='uri-component'}
    $login=@{username=$request.credential.UserName;password=$request.credential.GetNetworkCredential().Password}|ConvertTo-Json -Compress
    try {
        $access=Invoke-RestMethod "$origin/api/v1/admin/login" -Method Post -Headers $headers -ContentType 'application/json' -Body $login -SessionVariable webSession
    } finally { $login=$null }
    if (-not $access.authenticated) { throw 'Compte console P0 refusé.' }
    function Invoke-P0Api([string]$method,[string]$path,$data=$null,[hashtable]$extra=@{}) {
        $argsForRequest=@{Uri="$origin$path";Method=$method;Headers=($headers+$extra);WebSession=$webSession;TimeoutSec=70}
        if ($null -ne $data) {
            $argsForRequest.ContentType='application/json; charset=utf-8'
            $argsForRequest.Body=$data|ConvertTo-Json -Depth 16 -Compress
        }
        try { Invoke-RestMethod @argsForRequest } catch {
            $status=[int]$_.Exception.Response.StatusCode
            throw "$method $path HTTP $status"
        }
    }
    try {
        $accountPath="/api/v1/local-hub-accounts/$org/$hub"
        $sessionsPath="/api/v1/hubs/$org/$hub/sessions"
        $accounts=Invoke-P0Api Get $accountPath
        $state=Invoke-P0Api Get "$accountPath/application"
        $active=Invoke-P0Api Get $sessionsPath
        $account=@($accounts.accounts)
        $session=@($active.sessions)
        $profile=(Get-Content -LiteralPath 'C:\Kermaria-P0-Staging\ssl-p0-l2-r3.json' -Raw | ConvertFrom-Json).Profiles
        if ($state.state -cne 'applied' -or $state.policyRevision -ne '3' -or
            $state.policySha256 -cne 'df359c81662c29257183c3bb2cfe49ae00def438df83f3e293519b2e17c9004b' -or
            $account.Count -ne 1 -or $account[0].username -cne 'p0user' -or -not $account[0].enabled -or
            @($accounts.groups).Count -or $account[0].authenticationType -or
            -not $active.available -or $session.Count -ne 1 -or $session[0].portId -ne $profile.Port -or
            $session[0].generation -notmatch '^[a-f0-9]{32}$') { throw 'Compte ou session active hors du périmètre P0.' }
        $generation=$session[0].generation
        $actionAt=[DateTimeOffset]::UtcNow
        $spec=@{username='p0user';enabled=($request.action -eq 'Rotate');groupIds=@()
            allowModes=$account[0].allowModes;denyModes=$account[0].denyModes}
        if ($request.action -eq 'Rotate') { $spec.password=$request.rotated.GetNetworkCredential().Password }
        try { $changed=Invoke-P0Api Put $accountPath @{groups=@();accounts=@($spec)} @{'If-Match'=[string]$accounts.revision} }
        finally { $spec.Remove('password') }
        if ($changed.revision -le $accounts.revision -or $changed.accounts[0].subjectId -cne $account[0].subjectId -or
            $changed.accounts[0].enabled -ne ($request.action -eq 'Rotate')) { throw 'Modification du compte non confirmée.' }

        $appliedRevision=$null
        $appliedPolicy=$null
        if ($request.action -eq 'Revoke') {
            $review=Invoke-P0Api Post '/api/v1/policy-authoring/local-rights/prepare-current' @{
                organizationId=$org;hubId=$hub;accountRevision=[string]$changed.revision;expectedPolicySha256=$state.policySha256
            }
            if (@($review.blockers).Count -or @($review.changes).Count -ne 1 -or
                $review.changes[0].subjectId -cne $account[0].subjectId -or @($review.changes[0].nextModes).Count -or
                @($review.addedBindings).Count -or @($review.addedRules).Count -or $review.review.revision -ne 4 -or
                $review.review.confirmationSha256 -notmatch '^[a-f0-9]{64}$') { throw 'Revue de révocation divergente.' }
            $publication=Invoke-P0Api Post '/api/v1/policy-authoring/local-rights/confirm' @{
                confirmationSha256=$review.review.confirmationSha256;applyToEngine=$true
            }
            if ($publication.policySha256 -cne $review.review.policySha256) { throw 'Publication de révocation divergente.' }
            $appliedRevision='4'
            $appliedPolicy=$publication.policySha256
        }
        $deadline=[DateTime]::UtcNow.AddMinutes(2)
        $endedAt=$null
        do {
            try { $now=Invoke-P0Api Get $sessionsPath }
            catch {
                if ($request.action -ne 'Revoke' -or $_.Exception.Message -notmatch ' HTTP 503$') { throw }
                $now=@{available=$false;sessions=@()}
            }
            if ($now.available -and -not @($now.sessions | Where-Object generation -CEQ $generation).Count -and -not $endedAt) {
                $endedAt=[DateTimeOffset]::UtcNow.ToString('o')
            }
            $application=Invoke-P0Api Get "$accountPath/application"
            if ($endedAt -and ($request.action -eq 'Rotate' -or ($application.state -ceq 'applied' -and
                $application.policyRevision -eq $appliedRevision -and $application.policySha256 -ceq $appliedPolicy))) { break }
            Start-Sleep -Seconds 3
        } while ([DateTime]::UtcNow -lt $deadline)
        [pscustomobject]@{
            computer=$env:COMPUTERNAME;action=$request.action;changedAt=$actionAt.ToString('o')
            activePort=$session[0].portId;previousAccountRevision=$accounts.revision;newAccountRevision=$changed.revision
            oldSessionClosedAt=$endedAt;currentSessions=$now.sessions.Count;engineAvailable=$now.available
            application=$application|Select-Object state,reason,policyRevision,policySha256
        }
    } finally { try { $null=Invoke-P0Api Post '/api/v1/admin/logout' } catch {} }
}
$file='password-p0-'+$Action.ToLowerInvariant()+'.json'
$proof | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $EvidenceDirectory $file) -Encoding utf8
$proof | ConvertTo-Json -Depth 8
if (-not $proof.oldSessionClosedAt -or ($Action -eq 'Revoke' -and
    ($proof.application.state -cne 'applied' -or $proof.application.policyRevision -ne '4'))) {
    throw 'Fin de la session précédente ou révision de révocation non attestée.'
}
