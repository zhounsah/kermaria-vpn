[CmdletBinding()]
param([Parameter(Mandatory)][string]$EvidenceDirectory)
$ErrorActionPreference='Stop'
$stage=Get-Content -LiteralPath (Join-Path $EvidenceDirectory 'password-reconnect-component-staged.json') -Raw | ConvertFrom-Json
$backup=Get-Content -LiteralPath (Join-Path $EvidenceDirectory 'password-reconnect-backup-durable.json') -Raw | ConvertFrom-Json
$diagnostic=Get-Content -LiteralPath (Join-Path $EvidenceDirectory 'password-reconnect-rollback-acl-diagnostic.json') -Raw | ConvertFrom-Json
$out=Join-Path $EvidenceDirectory 'password-reconnect-file-acl-restored.json'
if((Test-Path -LiteralPath $out) -or $stage.operation -notmatch '^[a-f0-9]{32}$' -or
    $stage.guestDir -cne "C:\Kermaria-P0-Staging\PasswordReconnect-dad24c3c-$($stage.operation)" -or
    $diagnostic.operation -cne $stage.operation -or $diagnostic.aclMatches -ne $false -or
    $diagnostic.currentHash -cne $backup.sha256 -or $diagnostic.receiptHash -cne $backup.sha256 -or
    $diagnostic.tunnel -cne 'Stopped' -or $backup.signature -cne 'Valid'){throw 'Préconditions de restauration ACL non confirmées.'}
$request=@{directory=$stage.guestDir;operation=$stage.operation;hash=$backup.sha256;signer=$backup.signer;expectedAcl=$diagnostic.receiptAcl;beforeAcl=$diagnostic.currentAcl;directoryAcl=$diagnostic.directoryAcl}
$result=& (Join-Path $PSScriptRoot 'Invoke-P0Guest.ps1') -Role Client -EvidenceDirectory '.tmp/ssl-lead/receipts' -ArgumentList $request -ScriptBlock {
    param($request)
    $ErrorActionPreference='Stop'; $target='C:\Program Files\Kermaria VPN\Client\service\Kermaria.Agent.dll'; $dir=$request.directory
    $staging=Get-Item -LiteralPath $dir; $stageAcl=Get-Acl -LiteralPath $dir
    if(($staging.Attributes -band [IO.FileAttributes]::ReparsePoint) -or -not $stageAcl.AreAccessRulesProtected -or
        $stageAcl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin @('S-1-5-18','S-1-5-32-544') -or
        @($stageAcl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]) | Where-Object {$_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Value -notin @('S-1-5-18','S-1-5-32-544') -and ($_.FileSystemRights -band [Security.AccessControl.FileSystemRights]'Write,Delete,DeleteSubdirectoriesAndFiles,ChangePermissions,TakeOwnership')}).Count){throw 'Staging non protégé.'}
    $receipt=Get-Content -LiteralPath (Join-Path $dir 'rollback-receipt.json') -Raw | ConvertFrom-Json
    $journal=Join-Path $dir 'transaction.jsonl';$steps=@(Get-Content -LiteralPath $journal | ForEach-Object {($_|ConvertFrom-Json).step})
    if($receipt.operation -cne $request.operation -or $receipt.target -cne $target -or $receipt.original -cne $request.hash -or
        $receipt.targetAcl -cne $request.expectedAcl -or $steps -notcontains 'restore_replace_intent' -or $steps -contains 'restore_complete' -or
        (Get-Service KermariaVpnClientTunnel).Status -ne 'Stopped'){throw 'Journal ou état de retour arrière différent.'}
    foreach($path in @($target,(Join-Path $dir 'original.dll'),(Join-Path $dir 'atomic-original.dll'))){
        $item=Get-Item -LiteralPath $path;$sig=Get-AuthenticodeSignature -LiteralPath $path
        if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or (Get-FileHash -LiteralPath $path).Hash -cne $request.hash -or
            $sig.Status -ne 'Valid' -or $sig.SignerCertificate.Thumbprint -cne $request.signer){throw 'Original ou signature divergent.'}
    }
    if((Get-Acl -LiteralPath (Split-Path -Parent $target)).Sddl -cne $request.directoryAcl -or (Get-Acl -LiteralPath $target).Sddl -cne $request.beforeAcl){throw 'ACL ou répertoire modifiés depuis diagnostic.'}
    function Append([string]$step){$bytes=[Text.UTF8Encoding]::new($false).GetBytes((@{utc=[DateTimeOffset]::UtcNow.ToString('o');step=$step;detail=@{target=$target}}|ConvertTo-Json -Compress)+"`n");$f=[IO.FileStream]::new($journal,[IO.FileMode]::Append,[IO.FileAccess]::Write,[IO.FileShare]::Read,4096,[IO.FileOptions]::WriteThrough);try{$f.Write($bytes,0,$bytes.Length);$f.Flush($true)}finally{$f.Dispose()}}
    Append 'restore_acl_intent'
    $security=[Security.AccessControl.FileSecurity]::new()
    $security.SetSecurityDescriptorSddlForm($request.expectedAcl,[Security.AccessControl.AccessControlSections]'Owner,Group,Access')
    $targetInfo=[IO.FileInfo]::new($target)
    if($targetInfo.PSObject.Methods.Name -contains 'SetAccessControl'){$targetInfo.SetAccessControl($security)}
    else{[IO.FileSystemAclExtensions]::SetAccessControl($targetInfo,$security)}
    $actual=(Get-Acl -LiteralPath $target).Sddl
    if($actual -cne $request.expectedAcl -or (Get-FileHash -LiteralPath $target).Hash -cne $request.hash){throw 'ACL ou hash original non confirmés ; service reste arrêté.'}
    Append 'restore_acl_confirmed'
    [pscustomobject]@{computer=$env:COMPUTERNAME;utc=[DateTimeOffset]::UtcNow.ToString('o');status='acl_restored';sha256=$request.hash;acl=$actual;tunnel=(Get-Service KermariaVpnClientTunnel).Status.ToString();journalSha256=(Get-FileHash -LiteralPath $journal).Hash}
}
$result|ConvertTo-Json -Depth 6|Set-Content -LiteralPath $out -Encoding utf8
$result|ConvertTo-Json -Depth 6
