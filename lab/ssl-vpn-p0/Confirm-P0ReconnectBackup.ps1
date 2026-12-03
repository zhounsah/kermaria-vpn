[CmdletBinding()]
param([Parameter(Mandatory)][string]$EvidenceDirectory)
$ErrorActionPreference='Stop'
$stage=Get-Content -LiteralPath (Join-Path $EvidenceDirectory 'password-reconnect-component-staged.json') -Raw | ConvertFrom-Json
$backup=Get-Content -LiteralPath (Join-Path $EvidenceDirectory 'password-reconnect-component-backup.json') -Raw | ConvertFrom-Json
$out=Join-Path $EvidenceDirectory 'password-reconnect-backup-durable.json'
if((Test-Path -LiteralPath $out) -or $stage.operation -notmatch '^[a-f0-9]{32}$' -or
    $stage.guestDir -cne "C:\Kermaria-P0-Staging\PasswordReconnect-dad24c3c-$($stage.operation)" -or
    $backup.backup -cne (Join-Path $stage.guestDir 'original.dll') -or $backup.original -notmatch '^[A-F0-9]{64}$'){throw 'Preuve de sauvegarde invalide.'}
$request=@{directory=$stage.guestDir;hash=$backup.original;signer=$stage.signer}
$result=& (Join-Path $PSScriptRoot 'Invoke-P0Guest.ps1') -Role Client -EvidenceDirectory '.tmp/ssl-lead/receipts' -ArgumentList $request -ScriptBlock {
    param($request)
    $dir=Get-Item -LiteralPath $request.directory; $acl=Get-Acl -LiteralPath $request.directory
    if(($dir.Attributes -band [IO.FileAttributes]::ReparsePoint) -or -not $acl.AreAccessRulesProtected -or
        $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin @('S-1-5-18','S-1-5-32-544') -or
        @($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]) | Where-Object {$_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Value -notin @('S-1-5-18','S-1-5-32-544') -and ($_.FileSystemRights -band [Security.AccessControl.FileSystemRights]'Write,Delete,DeleteSubdirectoriesAndFiles,ChangePermissions,TakeOwnership')}).Count){throw 'Sauvegarde non protégée.'}
    $path=Join-Path $request.directory 'original.dll'; $file=Get-Item -LiteralPath $path
    if($file.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Sauvegarde redirigée.'}
    $stream=[IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
    try{$stream.Flush($true)}finally{$stream.Dispose()}
    $sig=Get-AuthenticodeSignature -LiteralPath $path; $hash=(Get-FileHash -LiteralPath $path).Hash
    if($hash -cne $request.hash -or $sig.Status -ne 'Valid' -or $sig.SignerCertificate.Thumbprint -cne $request.signer){throw 'Sauvegarde ou signature divergente.'}
    [pscustomobject]@{computer=$env:COMPUTERNAME;utc=[DateTimeOffset]::UtcNow.ToString('o');path=$path;sha256=$hash;signature=$sig.Status.ToString();signer=$sig.SignerCertificate.Thumbprint;flush='completed'}
}
$result|ConvertTo-Json -Depth 6|Set-Content -LiteralPath $out -Encoding utf8
$result|ConvertTo-Json -Depth 6
