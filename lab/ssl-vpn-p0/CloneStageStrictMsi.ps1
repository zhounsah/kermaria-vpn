#requires -Version 7.2
[CmdletBinding()]
param(
 [Parameter(Mandatory)][switch]$HumanIdentityConfirmed,
 [Parameter(Mandatory)][ValidatePattern('^[A-F0-9]{64}$')][string]$ExpectedSidSha256,
 [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{32}$')][string]$Operation,
 [Parameter(Mandatory)][string]$CredentialPath
)
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'CloneGuards.ps1')
Assert-CloneHumanGate $HumanIdentityConfirmed.IsPresent $ExpectedSidSha256
$root=(Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '../..')).Path
$msi=Join-Path $root 'Releases/Client/1.0.17/LAB_ONLY/run-fde2f19596cb4bb88cf61af5045e1cce/Kermaria-VPN-Client-1.0.17-win-x64-LAB_ONLY.msi'
$null=Assert-CloneStrictMsi $msi
$credential=Get-CloneCredential $CredentialPath
$guardSource=[IO.File]::ReadAllText((Join-Path $PSScriptRoot 'CloneGuards.ps1'))
$hostProbe=[IO.File]::ReadAllText((Join-Path $PSScriptRoot 'CloneHostProbe.ps1'))
$guestProbe=[IO.File]::ReadAllText((Join-Path $PSScriptRoot 'CloneGuestProbe.ps1'))
$request=@{operation=$Operation;sid=$ExpectedSidSha256;humanConfirmed=$HumanIdentityConfirmed.IsPresent;hostDir="F:\KermariaVPN\VM\SSL-P0\ClientClone\staging-$Operation";
    guestDir="C:\Kermaria-Clone-Staging\$Operation";file='Kermaria-VPN-Client-1.0.17-win-x64-LAB_ONLY.msi'}
$evidenceDir=Join-Path $root 'docs/evidence/ssl-p0-clone-install-20261202'
$evidence=Join-Path $evidenceDir "stage-$Operation.json"
if(Test-Path -LiteralPath $evidence){throw 'Reçu local déjà présent.'}
$hostSession=New-PSSession -ComputerName 'KERMARIA-SRV-01.home.bzh' -ErrorAction Stop
try {
    $probe=Invoke-Command -Session $hostSession -ArgumentList $request,$credential,$hostProbe,$guestProbe -ScriptBlock {
        param($request,$credential,$hostProbe,$guestProbe)
        & ([scriptblock]::Create($hostProbe)) -Request $request -Credential $credential -GuestProbe $guestProbe
    } -ErrorAction Stop
    Assert-CloneEvidence $probe $ExpectedSidSha256;Assert-CloneFreshProduct $probe
    Invoke-Command -Session $hostSession -ArgumentList $request,$credential,$hostProbe,$guestProbe,$guardSource -ScriptBlock {
        param($request,$credential,$hostProbe,$guestProbe,$guards)
        $ErrorActionPreference='Stop';. ([scriptblock]::Create($guards))
        $e=& ([scriptblock]::Create($hostProbe)) -Request $request -Credential $credential -GuestProbe $guestProbe
        Assert-CloneEvidence $e $request.sid;Assert-CloneFreshProduct $e
        $parent='F:\KermariaVPN\VM\SSL-P0\ClientClone';$item=Get-Item -LiteralPath $parent -Force;$acl=Get-Acl -LiteralPath $parent
        for($ancestor=$item.Parent;$null -ne $ancestor;$ancestor=$ancestor.Parent){if($ancestor.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Ancêtre staging hôte redirigé.'}}
        if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or -not $acl.AreAccessRulesProtected -or
           @($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])|Where-Object {$_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Value -notin @('S-1-5-18','S-1-5-32-544') -and ($_.FileSystemRights -band [Security.AccessControl.FileSystemRights]'Write,Delete,DeleteSubdirectoriesAndFiles,ChangePermissions,TakeOwnership')}).Count -or
           (Test-Path -LiteralPath $request.hostDir)){throw 'Staging hôte existant ou non protégé.'}
        $null=New-Item -ItemType Directory -Path $request.hostDir -ErrorAction Stop
        $created=Get-Item -LiteralPath $request.hostDir -Force;$createdAcl=Get-Acl -LiteralPath $request.hostDir
        if(($created.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
           @($createdAcl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])|Where-Object {$_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Value -notin @('S-1-5-18','S-1-5-32-544') -and ($_.FileSystemRights -band [Security.AccessControl.FileSystemRights]'Write,Delete,DeleteSubdirectoriesAndFiles,ChangePermissions,TakeOwnership')}).Count){throw 'ACL du nouveau staging hôte refusée.'}
        $journal=Join-Path $request.hostDir 'transaction.jsonl'
        $bytes=[Text.UTF8Encoding]::new($false).GetBytes((@{utc=[DateTimeOffset]::UtcNow.ToString('o');step='host_copy_intent';operation=$request.operation}|ConvertTo-Json -Compress)+"`n")
        $f=[IO.FileStream]::new($journal,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read,4096,[IO.FileOptions]::WriteThrough);try{$f.Write($bytes,0,$bytes.Length);$f.Flush($true)}finally{$f.Dispose()}
    } -ErrorAction Stop
    Copy-Item -LiteralPath $msi -Destination (Join-Path $request.hostDir $request.file) -ToSession $hostSession -ErrorAction Stop
    $result=Invoke-Command -Session $hostSession -ArgumentList $request,$credential,$hostProbe,$guestProbe,$guardSource -ScriptBlock {
        param($request,$credential,$hostProbe,$guestProbe,$guards)
        $ErrorActionPreference='Stop';. ([scriptblock]::Create($guards))
        $e=& ([scriptblock]::Create($hostProbe)) -Request $request -Credential $credential -GuestProbe $guestProbe
        Assert-CloneEvidence $e $request.sid;Assert-CloneFreshProduct $e
        $hostMsi=Join-Path $request.hostDir $request.file;$null=Assert-CloneStrictMsi $hostMsi
        $journal=Join-Path $request.hostDir 'transaction.jsonl'
        function Append([string]$step){$bytes=[Text.UTF8Encoding]::new($false).GetBytes((@{utc=[DateTimeOffset]::UtcNow.ToString('o');step=$step;operation=$request.operation}|ConvertTo-Json -Compress)+"`n");$f=[IO.FileStream]::new($journal,[IO.FileMode]::Append,[IO.FileAccess]::Write,[IO.FileShare]::Read,4096,[IO.FileOptions]::WriteThrough);try{$f.Write($bytes,0,$bytes.Length);$f.Flush($true)}finally{$f.Dispose()}}
        Append 'host_copy_confirmed';Append 'guest_copy_intent'
        $guest=New-PSSession -VMId ([guid]'371a79f4-724c-47d5-ba99-501df8ea3db9') -Credential $credential -ErrorAction Stop
        try {
            Invoke-Command -Session $guest -ArgumentList $request,$guestProbe,$guards -ScriptBlock {
                param($request,$probe,$guards)
                $ErrorActionPreference='Stop';. ([scriptblock]::Create($guards))
                $g=& ([scriptblock]::Create($probe)) -Request $request
                if($g.machineSidSha256 -cne $request.sid -or $g.computer -cne 'KVP-P0-CLONE1' -or $g.domain -ne $false -or $g.admin -ne $true -or $g.secureBoot -ne $true -or $g.tpmPresent -ne $true -or $g.tpmReady -ne $true){throw 'Identité invitée modifiée.'}
                Assert-CloneFreshProduct $g
                $base='C:\Kermaria-Clone-Staging'
                if(-not (Test-Path -LiteralPath $base)){
                    $security=New-Object Security.AccessControl.DirectorySecurity;$security.SetAccessRuleProtection($true,$false)
                    foreach($sid in @('S-1-5-18','S-1-5-32-544')){$security.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new($sid),'FullControl','ContainerInherit,ObjectInherit','None','Allow'))}
                    $null=[IO.Directory]::CreateDirectory($base,$security)
                }
                $item=Get-Item -LiteralPath $base -Force;$acl=Get-Acl -LiteralPath $base
                if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or -not $acl.AreAccessRulesProtected -or
                   @($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])|Where-Object {$_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Value -notin @('S-1-5-18','S-1-5-32-544') -and ($_.FileSystemRights -band [Security.AccessControl.FileSystemRights]'Write,Delete,DeleteSubdirectoriesAndFiles,ChangePermissions,TakeOwnership')}).Count -or
                   (Test-Path -LiteralPath $request.guestDir)){throw 'Staging invité existant ou non protégé.'}
                $null=New-Item -ItemType Directory -Path $request.guestDir -ErrorAction Stop
            } -ErrorAction Stop
            Copy-Item -LiteralPath $hostMsi -Destination (Join-Path $request.guestDir $request.file) -ToSession $guest -ErrorAction Stop
            $guestProof=Invoke-Command -Session $guest -ArgumentList $request,$guards,$guestProbe -ScriptBlock {
                param($request,$guards,$probe)
                $ErrorActionPreference='Stop';. ([scriptblock]::Create($guards));$g=& ([scriptblock]::Create($probe)) -Request $request
                if($g.machineSidSha256 -cne $request.sid -or $g.computer -cne 'KVP-P0-CLONE1' -or $g.domain -ne $false -or $g.admin -ne $true -or $g.secureBoot -ne $true -or $g.tpmPresent -ne $true -or $g.tpmReady -ne $true){throw 'Identité invitée modifiée après copie.'}
                Assert-CloneFreshProduct $g;$path=Join-Path $request.guestDir $request.file
                $s=Assert-CloneStrictMsi $path
                [pscustomobject]@{computer=$env:COMPUTERNAME;sha256=$s.sha256;signature=$s.signature;signer=$s.signer}
            } -ErrorAction Stop
        }finally{Remove-PSSession -Session $guest}
        Append 'guest_copy_confirmed'
        [pscustomobject]@{utc=[DateTimeOffset]::UtcNow.ToString('o');operation=$request.operation;hostDir=$request.hostDir;guestDir=$request.guestDir;
            cloneGuid=$script:CloneVmId;guest=$guestProof;machineSidSha256=$request.sid;hostJournalSha256=(Get-FileHash -LiteralPath $journal).Hash}
    } -ErrorAction Stop
    if(-not (Test-Path -LiteralPath $evidenceDir)){New-Item -ItemType Directory -Path $evidenceDir -ErrorAction Stop|Out-Null}
    $bytes=[Text.UTF8Encoding]::new($false).GetBytes(($result|ConvertTo-Json -Depth 7))
    $file=[IO.FileStream]::new($evidence,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read,4096,[IO.FileOptions]::WriteThrough)
    try{$file.Write($bytes,0,$bytes.Length);$file.Flush($true)}finally{$file.Dispose()}
    $result|ConvertTo-Json -Depth 7
}finally{Remove-PSSession -Session $hostSession}
