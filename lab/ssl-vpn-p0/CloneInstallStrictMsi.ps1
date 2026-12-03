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
$release=Join-Path $root 'Releases/Client/1.0.17/LAB_ONLY/run-fde2f19596cb4bb88cf61af5045e1cce'
$msi=Join-Path $release 'Kermaria-VPN-Client-1.0.17-win-x64-LAB_ONLY.msi'
$null=Assert-CloneStrictMsi $msi
$manifestPath=Join-Path $release 'manifest.json'
$manifest=Read-CloneManifest $manifestPath
$evidenceDir=Join-Path $root 'docs/evidence/ssl-p0-clone-install-20261202';$stagePath=Join-Path $evidenceDir "stage-$Operation.json";$output=Join-Path $evidenceDir "install-$Operation.json"
if((Test-Path -LiteralPath $output) -or -not (Test-Path -LiteralPath $stagePath -PathType Leaf)){throw 'Reçu de staging absent ou résultat déjà présent.'}
$stage=Get-Content -LiteralPath $stagePath -Raw|ConvertFrom-Json
$hostDir="F:\KermariaVPN\VM\SSL-P0\ClientClone\staging-$Operation";$guestDir="C:\Kermaria-Clone-Staging\$Operation";$file='Kermaria-VPN-Client-1.0.17-win-x64-LAB_ONLY.msi'
if($stage.operation -cne $Operation -or $stage.cloneGuid -cne $script:CloneVmId -or $stage.machineSidSha256 -cne $ExpectedSidSha256 -or
   $stage.hostDir -cne $hostDir -or $stage.guestDir -cne $guestDir -or $stage.guest.sha256 -cne $script:CloneMsiHash -or
   $stage.guest.signer -cne $script:CloneMsiSigner -or $stage.guest.signature -cne 'Valid'){throw 'Reçu de staging divergent.'}
$credential=Get-CloneCredential $CredentialPath
$guards=[IO.File]::ReadAllText((Join-Path $PSScriptRoot 'CloneGuards.ps1'));$hostProbe=[IO.File]::ReadAllText((Join-Path $PSScriptRoot 'CloneHostProbe.ps1'))
$guestProbe=[IO.File]::ReadAllText((Join-Path $PSScriptRoot 'CloneGuestProbe.ps1'));$guestInstall=[IO.File]::ReadAllText((Join-Path $PSScriptRoot 'CloneGuestInstall.ps1'))
$request=@{operation=$Operation;sid=$ExpectedSidSha256;humanConfirmed=$HumanIdentityConfirmed.IsPresent;hostDir=$hostDir;guestDir=$guestDir;file=$file;files=@($manifest.files)}
$hostSession=New-PSSession -ComputerName 'KERMARIA-SRV-01.home.bzh' -ErrorAction Stop
try {
    $result=Invoke-Command -Session $hostSession -ArgumentList $request,$credential,$hostProbe,$guestProbe,$guestInstall,$guards,$stage.hostJournalSha256 -ScriptBlock {
        param($request,$credential,$hostProbe,$guestProbe,$guestInstall,$guards,$expectedJournal)
        $ErrorActionPreference='Stop';. ([scriptblock]::Create($guards))
        $e=& ([scriptblock]::Create($hostProbe)) -Request $request -Credential $credential -GuestProbe $guestProbe
        Assert-CloneEvidence $e $request.sid;Assert-CloneFreshProduct $e
        $hostItem=Get-Item -LiteralPath $request.hostDir -Force;$acl=Get-Acl -LiteralPath $request.hostDir
        if(($hostItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -or @($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])|Where-Object {$_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Value -notin @('S-1-5-18','S-1-5-32-544') -and ($_.FileSystemRights -band [Security.AccessControl.FileSystemRights]'Write,Delete,DeleteSubdirectoriesAndFiles,ChangePermissions,TakeOwnership')}).Count){throw 'Staging hôte non protégé.'}
        $journal=Join-Path $request.hostDir 'transaction.jsonl'
        if((Get-FileHash -LiteralPath $journal).Hash -cne $expectedJournal){throw 'Journal de staging modifié.'}
        $events=@(Get-Content -LiteralPath $journal|ForEach-Object {$_|ConvertFrom-Json})
        if(($events.step -join ',') -cne 'host_copy_intent,host_copy_confirmed,guest_copy_intent,guest_copy_confirmed' -or @($events|Where-Object {$_.operation -cne $request.operation}).Count){throw 'Journal de staging incomplet ou rejoué.'}
        $path=Join-Path $request.hostDir $request.file;$null=Assert-CloneStrictMsi $path
        function Append([string]$step,[object]$details){$row=@{utc=[DateTimeOffset]::UtcNow.ToString('o');step=$step;operation=$request.operation;details=$details}|ConvertTo-Json -Compress -Depth 5;$bytes=[Text.UTF8Encoding]::new($false).GetBytes($row+"`n");$f=[IO.FileStream]::new($journal,[IO.FileMode]::Append,[IO.FileAccess]::Write,[IO.FileShare]::Read,4096,[IO.FileOptions]::WriteThrough);try{$f.Write($bytes,0,$bytes.Length);$f.Flush($true)}finally{$f.Dispose()}}
        Append 'install_intent' @{cloneGuid=$script:CloneVmId;sidSha256=$request.sid}
        try {
            $guest=New-PSSession -VMId ([guid]'371a79f4-724c-47d5-ba99-501df8ea3db9') -Credential $credential -ErrorAction Stop
            try{$proof=Invoke-Command -Session $guest -ArgumentList $request,$guards,$guestProbe -ScriptBlock ([scriptblock]::Create($guestInstall)) -ErrorAction Stop}
            finally{Remove-PSSession -Session $guest}
            Append 'install_verified' @{exitCode=$proof.exitCode;verifiedFiles=$proof.verifiedFiles}
            [pscustomobject]@{utc=[DateTimeOffset]::UtcNow.ToString('o');operation=$request.operation;cloneGuid=$script:CloneVmId;guest=$proof;hostJournalSha256=(Get-FileHash -LiteralPath $journal).Hash}
        }catch{Append 'install_unconfirmed' @{errorType=$_.Exception.GetType().FullName};throw}
    } -ErrorAction Stop
    $bytes=[Text.UTF8Encoding]::new($false).GetBytes(($result|ConvertTo-Json -Depth 9))
    $out=[IO.FileStream]::new($output,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read,4096,[IO.FileOptions]::WriteThrough)
    try{$out.Write($bytes,0,$bytes.Length);$out.Flush($true)}finally{$out.Dispose()}
    $result|ConvertTo-Json -Depth 9
}finally{Remove-PSSession -Session $hostSession}
