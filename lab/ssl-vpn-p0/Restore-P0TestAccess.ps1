[CmdletBinding()]
param([Parameter(Mandatory)][string]$EvidenceDirectory)
$ErrorActionPreference = 'Stop'
$root = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'KermariaQualification-SSL-P0'
if (-not (Get-Acl -LiteralPath $root).AreAccessRulesProtected) { throw 'Stockage DPAPI P0 non protégé.' }
$credential = Import-Clixml -LiteralPath (Join-Path $root 'ProductAdmin.cred.xml')
if ($credential -isnot [pscredential] -or $credential.UserName -cne 'p0admin') { throw 'Administrateur P0 divergent.' }
$result = & (Join-Path $PSScriptRoot 'Invoke-P0Guest.ps1') -Role Server -EvidenceDirectory $EvidenceDirectory -ArgumentList $credential -ScriptBlock {
    param($credential)
    $ErrorActionPreference = 'Stop'
    $origin = 'http://127.0.0.1:19149'
    $headers = @{Origin=$origin;'X-Change-Reason'='Recette%20SSL%20P0%20reactivation%20explicite';'X-Change-Reason-Encoding'='uri-component'}
    $body = @{username=$credential.UserName;password=$credential.GetNetworkCredential().Password} | ConvertTo-Json -Compress
    try { $null = Invoke-RestMethod "$origin/api/v1/admin/login" -Method Post -Headers $headers -ContentType 'application/json' -Body $body -SessionVariable session }
    finally { $body = $null }
    function Invoke-P0([string]$method,[string]$path,$data=$null,[hashtable]$extra=@{}) {
        $argsForRequest=@{Uri="$origin$path";Method=$method;Headers=($headers+$extra);WebSession=$session;TimeoutSec=80}
        if ($null -ne $data) { $argsForRequest.ContentType='application/json'; $argsForRequest.Body=$data|ConvertTo-Json -Depth 20 -Compress }
        Invoke-RestMethod @argsForRequest
    }
    try {
        $accountPath='/api/v1/local-hub-accounts/ssl-p0-org/ssl-p0-hub'
        $accounts=Invoke-P0 Get $accountPath
        $before=Invoke-P0 Get "$accountPath/application"
        if ($accounts.revision -ne '3' -or @($accounts.accounts).Count -ne 1 -or @($accounts.groups).Count -ne 0 -or
            $accounts.accounts[0].username -cne 'p0user' -or $accounts.accounts[0].enabled -or
            @($accounts.accounts[0].allowModes).Count -ne 1 -or $accounts.accounts[0].allowModes[0] -cne 'l2' -or
            $before.state -cne 'applied' -or $before.policyRevision -ne '4') { throw 'État P0 initial différent ; aucune mutation.' }
        if ((Invoke-P0 Get '/api/v1/engine-setup/policy/recovery').manualReviewRequired) { throw 'Revue manuelle requise.' }
        $account=$accounts.accounts[0]
        $desired=@{username=$account.username;enabled=$true;groupIds=@();allowModes=@('l2');denyModes=@()}
        $changed=Invoke-P0 Put $accountPath @{groups=@();accounts=@($desired)} @{'If-Match'=[string]$accounts.revision}
        if (@($changed.accounts).Count -ne 1 -or $changed.accounts[0].subjectId -cne $account.subjectId -or
            -not $changed.accounts[0].enabled -or $changed.revision -le $accounts.revision) { throw 'Compte modifié non confirmé ; examiner le banc.' }
        $review=Invoke-P0 Post '/api/v1/policy-authoring/local-rights/prepare-current' @{
            organizationId='ssl-p0-org';hubId='ssl-p0-hub';accountRevision=[string]$changed.revision;expectedPolicySha256=$before.policySha256
        }
        $added=@($review.addedBindings)
        if (@($review.blockers).Count -or $review.bridgeChanged -or $review.renewalReviewedHubs -or
            @($review.removedRules).Count -or @($review.addedRules).Count -or $added.Count -ne 1 -or
            $added[0].subjectId -cne $account.subjectId -or $added[0].vlanId -ne 61 -or
            ($added[0].sourceMac -replace '[:-]','').ToUpperInvariant() -cne '7E8D360DFFD7' -or
            $review.review.revision -ne 5 -or $review.review.confirmationSha256 -notmatch '^[a-f0-9]{64}$') {
            throw 'Revue différente du seul accès P0 attendu ; compte activé mais publication non confirmée.'
        }
        $published=Invoke-P0 Post '/api/v1/policy-authoring/local-rights/confirm' @{
            confirmationSha256=$review.review.confirmationSha256;applyToEngine=$true
        }
        if ($published.policySha256 -cne $review.review.policySha256) { throw 'Politique différente de la revue.' }
        $deadline=[datetime]::UtcNow.AddSeconds(80)
        do { $after=Invoke-P0 Get "$accountPath/application"; if ($after.state -ceq 'applied') { break }; Start-Sleep -Seconds 2 } while ([datetime]::UtcNow -lt $deadline)
        if ($after.state -cne 'applied' -or $after.policyRevision -ne '5' -or $after.policySha256 -cne $published.policySha256) {
            throw 'Application moteur non confirmée.'
        }
        [pscustomobject]@{computer=$env:COMPUTERNAME;utc=[datetime]::UtcNow.ToString('o');previousAccountRevision=$accounts.revision;
            accountRevision=$changed.revision;previousPolicyRevision=$before.policyRevision;policyRevision=$after.policyRevision;
            policySha256=$after.policySha256;application=$after.state;vlan=$added[0].vlanId;mac=$added[0].sourceMac}
    } finally { try { $null=Invoke-P0 Post '/api/v1/admin/logout' } catch {} }
}
$result | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $EvidenceDirectory 'p0-test-access-restored.json') -Encoding utf8
$result | ConvertTo-Json -Depth 8
