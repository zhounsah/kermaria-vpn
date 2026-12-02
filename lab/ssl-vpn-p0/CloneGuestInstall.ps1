param([Parameter(Mandatory)]$Request,[Parameter(Mandatory)][string]$Guards,[Parameter(Mandatory)][string]$Probe)
$ErrorActionPreference='Stop'
. ([scriptblock]::Create($Guards))
Assert-CloneHumanGate ($Request.humanConfirmed -eq $true) $Request.sid
if($Request.operation -cnotmatch '^[a-f0-9]{32}$' -or
   $Request.guestDir -cne "C:\Kermaria-Clone-Staging\$($Request.operation)" -or
   $Request.file -cne 'Kermaria-VPN-Client-1.0.17-win-x64-LAB_ONLY.msi' -or @($Request.files).Count -ne 1118){throw 'Paramètres invités ambigus.'}
$names=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
foreach($entry in $Request.files){if($entry.path -notmatch '^[A-Za-z0-9._/-]+$' -or $entry.path.StartsWith('/') -or
    @($entry.path.Split('/')|Where-Object {$_ -in @('','.','..')}).Count -or $entry.sha256 -cnotmatch '^[A-F0-9]{64}$' -or -not $names.Add($entry.path)){throw 'Inventaire invité ambigu.'}}
$g=& ([scriptblock]::Create($Probe)) -Request $Request
if($g.machineSidSha256 -cne $Request.sid -or $g.computer -cne 'KVP-P0-CLONE1' -or $g.domain -ne $false -or
   $g.admin -ne $true -or $g.secureBoot -ne $true -or $g.tpmPresent -ne $true -or $g.tpmReady -ne $true){throw 'Identité invitée modifiée.'}
Assert-CloneFreshProduct $g
$dir=$Request.guestDir;$base='C:\Kermaria-Clone-Staging';$parent=Get-Item -LiteralPath $base -Force;$folder=Get-Item -LiteralPath $dir -Force
foreach($item in @($parent,$folder)){
    $acl=Get-Acl -LiteralPath $item.FullName
    if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
       @($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])|Where-Object {$_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Value -notin @('S-1-5-18','S-1-5-32-544') -and ($_.FileSystemRights -band [Security.AccessControl.FileSystemRights]'Write,Delete,DeleteSubdirectoriesAndFiles,ChangePermissions,TakeOwnership')}).Count){throw 'ACL ou chemin staging invité refusé.'}
}
if(-not (Get-Acl -LiteralPath $base).AreAccessRulesProtected){throw 'Staging invité non protégé.'}
$items=@(Get-ChildItem -LiteralPath $dir -Force)
if($items.Count -ne 1 -or $items[0].Name -cne $Request.file -or $items[0].PSIsContainer){throw 'Contenu staging inattendu.'}
$path=Join-Path $dir $Request.file;$null=Assert-CloneStrictMsi $path
foreach($key in @('HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer','HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Installer','HKCU:\SOFTWARE\Policies\Microsoft\Windows\Installer')){
    if(Test-Path -LiteralPath $key -ErrorAction Stop){$policy=Get-ItemProperty -LiteralPath $key -ErrorAction Stop
        $setting=$policy.PSObject.Properties['DisableRollback'];if($null -ne $setting -and $setting.Value -ne 0){throw 'Rollback Windows Installer désactivé ou ambigu.'}}
}
$journal=Join-Path $dir 'client-install.jsonl';$log=Join-Path $dir 'client-msi.log'
if((Test-Path -LiteralPath $journal) -or (Test-Path -LiteralPath $log)){throw "Journal d’installation déjà présent."}
function Append([string]$step,[object]$details){$row=@{utc=[DateTimeOffset]::UtcNow.ToString('o');step=$step;operation=$Request.operation;details=$details}|ConvertTo-Json -Compress -Depth 5;$bytes=[Text.UTF8Encoding]::new($false).GetBytes($row+"`n");$mode=if($step -ceq 'install_intent'){[IO.FileMode]::CreateNew}else{[IO.FileMode]::Append};$f=[IO.FileStream]::new($journal,$mode,[IO.FileAccess]::Write,[IO.FileShare]::Read,4096,[IO.FileOptions]::WriteThrough);try{$f.Write($bytes,0,$bytes.Length);$f.Flush($true)}finally{$f.Dispose()}}
Append 'install_intent' @{sha256=$script:CloneMsiHash;sidSha256=$Request.sid;productAbsent=$true}
$held=[IO.FileStream]::new($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
try {
    # Keep the exact MSI locked from the final signature/table check through
    # the installer exit; a prior verification alone would permit substitution.
    $null=Assert-CloneStrictMsi $path
    $msiArguments=@('/i',('"'+$path+'"'),'/qn','/norestart','/L*v',('"'+$log+'"'))
    $process=Start-Process -FilePath "$env:SystemRoot\System32\msiexec.exe" -ArgumentList $msiArguments -WindowStyle Hidden -PassThru -ErrorAction Stop
    if(-not $process.WaitForExit(600000)){Append 'installer_still_running' @{processId=$process.Id};throw 'Installation toujours en cours après dix minutes ; aucun rejeu.'}
}finally{$held.Dispose()}
Append 'installer_returned' @{exitCode=$process.ExitCode}
if($process.ExitCode -ne 0){throw "Installation non confirmée (code $($process.ExitCode)); journal conservé."}
$missing=@();$changed=@();$target='C:\Program Files\Kermaria VPN\Client'
foreach($expected in $Request.files){$file=Join-Path $target $expected.path;if(-not (Test-Path -LiteralPath $file -PathType Leaf)){$missing+=$expected.path;continue}
    $item=Get-Item -LiteralPath $file -Force;$bad=[bool]($item.Attributes -band [IO.FileAttributes]::ReparsePoint)
    for($p=$item.Directory;$null -ne $p;$p=$p.Parent){if($p.Attributes -band [IO.FileAttributes]::ReparsePoint){$bad=$true;break}}
    if($bad -or (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash -cne $expected.sha256){$changed+=$expected.path}}
if($missing.Count -or $changed.Count){Append 'verification_failed' @{missing=$missing;changed=$changed};throw 'Fichiers MSI après installation non confirmés.'}
$services=@(Get-CimInstance Win32_Service|Where-Object {$_.Name -like 'KermariaVpnClient*'}|Select-Object Name,State,StartName,StartMode,PathName)
$expectedServices=@{
    KermariaVpnClientService='"C:\Program Files\Kermaria VPN\Client\host\Kermaria.ServiceHost.exe" --role supervisor';
    KermariaVpnClientPolicy='"C:\Program Files\Kermaria VPN\Client\host\Kermaria.ServiceHost.exe" --role policy';
    KermariaVpnClientTrayManager='"C:\Program Files\Kermaria VPN\Client\host\Kermaria.ServiceHost.exe" --role tray';
    KermariaVpnClientTunnel='"C:\Program Files\Kermaria VPN\Client\service\Kermaria.Agent.exe" --service-tunnel';
    KermariaVpnClientUpdater='"C:\Program Files\Kermaria VPN\Client\updater\Kermaria.Update.Service.exe" --service-updater'
}
if($services.Count -ne 5 -or @($services|Where-Object {-not $expectedServices.ContainsKey($_.Name) -or $_.PathName -cne $expectedServices[$_.Name] -or $_.StartName -cne 'LocalSystem'}).Count -or
   @($services|Where-Object {$_.Name -eq 'KermariaVpnClientUpdater' -and $_.StartMode -ne 'Disabled'}).Count){
    Append 'verification_failed' @{reason='service_inventory'};throw 'Services MSI après installation non confirmés.'}
$versions=@(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue|Where-Object {$_.Publisher -eq 'Kermaria' -and $_.DisplayVersion -eq '1.0.17'}|Select-Object DisplayName,DisplayVersion,PSChildName)
if($versions.Count -ne 1 -or $versions[0].PSChildName -cne '{C8C9B14F-A6A1-4D19-BEF0-63910750AB6F}'){
    Append 'verification_failed' @{reason='product_version_or_identity'};throw 'Produit installé non confirmé.'}
Append 'install_verified' @{fileCount=$Request.files.Count;productVersion='1.0.17'}
[pscustomobject]@{computer=$env:COMPUTERNAME;utc=[DateTimeOffset]::UtcNow.ToString('o');exitCode=$process.ExitCode;verifiedFiles=$Request.files.Count;
    services=$services;products=$versions;msiLogSha256=(Get-FileHash -LiteralPath $log).Hash;guestJournalSha256=(Get-FileHash -LiteralPath $journal).Hash}
