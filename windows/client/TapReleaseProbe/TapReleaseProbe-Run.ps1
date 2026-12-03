[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$SignedExecutable,
    [Parameter(Mandatory)][ValidatePattern('^[A-Fa-f0-9]{64}$')][string]$ExpectedSha256,
    [Parameter(Mandatory)][ValidatePattern('^[A-Fa-f0-9]{40}$')][string]$SignerThumbprint,
    [Parameter(Mandatory)][ValidatePattern('^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$')][string]$LeaseObtainedUtc,
    [Parameter(Mandatory)][string]$EvidenceDirectory,
    [switch]$ExecuteNative
)
$ErrorActionPreference = 'Stop'
if (-not $ExecuteNative) { throw 'Exécution native non demandée ; aucune opération effectuée.' }
$source=Get-Item -LiteralPath $SignedExecutable
if ($source.PSIsContainer -or ($source.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
    (Get-FileHash -LiteralPath $source.FullName -Algorithm SHA256).Hash -ine $ExpectedSha256) { throw 'Binaire source divergent.' }
$signature=Get-AuthenticodeSignature -LiteralPath $source.FullName
if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Thumbprint -ine $SignerThumbprint) { throw 'Signature source non approuvée.' }
$repo=(Resolve-Path (Join-Path $PSScriptRoot '../../..')).Path
$guest=Join-Path $repo 'lab/ssl-vpn-p0/Invoke-P0Guest.ps1'
$name='TapReleaseProbe-' + $ExpectedSha256.ToUpperInvariant().Substring(0,16) + '-' + [guid]::NewGuid().ToString('N') + '.exe'
$hostPath=Join-Path 'F:\KermariaVPN\VM\SSL-P0\Staging' $name
$session=New-PSSession -ComputerName 'KERMARIA-SRV-01.home.bzh'
try {
    Invoke-Command -Session $session -ArgumentList $hostPath -ScriptBlock {
        param($path)
        if ($env:COMPUTERNAME -cne 'KERMARIA-SRV-01' -or (Test-Path -LiteralPath $path)) { throw 'Hôte ou cible de transfert incorrects.' }
        $parent=Get-Item -LiteralPath (Split-Path -Parent $path)
        if ($parent.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Staging hôte redirigé.' }
    }
    Copy-Item -LiteralPath $source.FullName -Destination $hostPath -ToSession $session -ErrorAction Stop
    Invoke-Command -Session $session -ArgumentList $hostPath,$ExpectedSha256,$SignerThumbprint -ScriptBlock {
        param($path,$hash,$signer)
        $sig=Get-AuthenticodeSignature -LiteralPath $path
        if ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ine $hash -or
            $sig.Status -ne 'Valid' -or $sig.SignerCertificate.Thumbprint -ine $signer) { throw 'Copie hôte non vérifiée.' }
    }
} finally { Remove-PSSession -Session $session }
$copy=& $guest -Role Client -EvidenceDirectory $EvidenceDirectory -HostFile $hostPath
if ($copy.sha256 -ine $ExpectedSha256 -or $copy.computer -cne 'KVP-P0-CLIENT' -or $copy.file -cne $name) { throw 'Copie invitée non confirmée.' }
$request=@{name=$name;hash=$ExpectedSha256;signer=$SignerThumbprint;lease=$LeaseObtainedUtc}
& $guest -Role Client -EvidenceDirectory $EvidenceDirectory -ArgumentList $request -ScriptBlock {
    param($request)
    $ErrorActionPreference = 'Stop'
    $root='C:\Kermaria-P0-Staging'; $path=Join-Path $root $request.name; $journal=Join-Path $root 'tap-release-no-relay.jsonl'
    $dir=Get-Item -LiteralPath $root
    if (($dir.Attributes -band [IO.FileAttributes]::ReparsePoint) -or -not (Get-Acl -LiteralPath $root).AreAccessRulesProtected -or
        (Test-Path -LiteralPath $journal)) { throw 'Staging ou journal préexistant non accepté.' }
    $acl=Get-Acl -LiteralPath $root
    $allowed=@('S-1-5-18','S-1-5-32-544')
    $owner=$acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    if ($owner -notin $allowed -or @($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]) | Where-Object {
        $_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Value -notin $allowed -and
        ($_.FileSystemRights -band [Security.AccessControl.FileSystemRights]'Write,Delete,DeleteSubdirectoriesAndFiles,ChangePermissions,TakeOwnership')
    }).Count -ne 0) { throw 'ACL du staging non approuvée.' }
    $signature=Get-AuthenticodeSignature -LiteralPath $path
    if ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ine $request.hash -or $signature.Status -ne 'Valid' -or
        $signature.SignerCertificate.Thumbprint -ine $request.signer) { throw 'Binaire invité non approuvé.' }
    $extract=Join-Path $root ('tap-probe-extract-' + [guid]::NewGuid().ToString('N'))
    $null=New-Item -ItemType Directory -Path $extract -ErrorAction Stop
    if ((Get-Item -LiteralPath $extract).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Répertoire de runtime redirigé.' }
    $env:DOTNET_BUNDLE_EXTRACT_BASE_DIR=$extract
    $env:KVP_TAP_RELEASE_PROBE='LAB_ONLY'
    $previousErrorAction=$ErrorActionPreference
    try { $ErrorActionPreference='Continue'; $output=@(& $path --run LAB_ONLY 198.51.100.100 24 198.51.100.2 198.51.100.2 $request.lease 2>&1); $code=$LASTEXITCODE }
    finally { $ErrorActionPreference=$previousErrorAction; Remove-Item Env:\KVP_TAP_RELEASE_PROBE,Env:\DOTNET_BUNDLE_EXTRACT_BASE_DIR -ErrorAction SilentlyContinue }
    $journalExists=Test-Path -LiteralPath $journal -PathType Leaf
    [pscustomobject]@{
        computer=$env:COMPUTERNAME; utc=[DateTimeOffset]::UtcNow.ToString('o'); exitCode=$code
        executableSha256=$request.hash; signer=$request.signer; output=@($output | ForEach-Object { "$_" })
        journalPath=if($journalExists){$journal}else{$null}; journalSha256=if($journalExists){(Get-FileHash -LiteralPath $journal).Hash}else{$null}
        journal=if($journalExists){@(Get-Content -LiteralPath $journal)}else{@()}; extractionDirectory=$extract
    }
}
