#requires -Version 7.2
param([Parameter(Mandatory)][string]$Msi,[Parameter(Mandatory)][string]$ExpectedSha256,
      [Parameter(Mandatory)][string]$EvidenceRoot)
$ErrorActionPreference='Stop'
$env:PSModulePath=(Join-Path $PSHOME 'Modules')+';'+(Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\Modules')
if(-not $IsWindows -or [Environment]::MachineName -cne 'KVP-MCTRL-LAB' -or
 (Get-CimInstance Win32_ComputerSystemProduct).UUID -ine '28a326a2-2bb1-4480-899e-71825c2b9405' -or
 (Get-CimInstance Win32_ComputerSystem).PartOfDomain){throw 'Exact authorized workgroup guest required'}
if((Get-FileHash -LiteralPath $Msi).Hash -ine $ExpectedSha256){throw 'Pinned MSI mismatch'}
$sig=Get-AuthenticodeSignature -LiteralPath $Msi
if($sig.Status -ne 'Valid' -or $sig.SignerCertificate.GetCertHashString('SHA256') -ine 'C1F8B690188BE9E0AE5583E7168B4A30BA73CE5AB4873A2E754DEA60FF992CD4'){throw 'MSI signer mismatch'}
if(-not $EvidenceRoot.StartsWith('C:\LAB_ONLY\',[StringComparison]::OrdinalIgnoreCase) -or (Test-Path $EvidenceRoot)){throw 'Fresh owned evidence root required'}
New-Item -ItemType Directory $EvidenceRoot|Out-Null
$names=@('KermariaVpnClientPolicy','KermariaVpnClientTrayManager','KermariaVpnClientTunnel','KermariaVpnClientService','KermariaVpnClientUpdater')
$install=Join-Path $env:ProgramFiles 'Kermaria VPN\Client';$data=Join-Path $env:ProgramData 'KermariaVPN\Client'
if(@(Get-Service $names -ErrorAction SilentlyContinue).Count -or (Test-Path $install) -or (Test-Path $data)){throw 'Preserve pre-existing client services and directories'}
function Emit($event,$value){[ordered]@{utc=[DateTime]::UtcNow.ToString('o');event=$event;value=$value}|ConvertTo-Json -Depth 8 -Compress|Write-Output}
function Snapshot {
 [ordered]@{ip=@(Get-NetIPAddress -AddressFamily IPv4|Select-Object IPAddress,PrefixLength,InterfaceIndex);routes=@(Get-NetRoute -AddressFamily IPv4|Select-Object DestinationPrefix,NextHop,InterfaceIndex,RouteMetric);dns=@(Get-DnsClientServerAddress -AddressFamily IPv4|Select-Object InterfaceIndex,ServerAddresses);services=@(Get-Service 'Kermaria*' -ErrorAction SilentlyContinue|Where-Object Name -notin $names|Select-Object Name,Status,StartType)}
}
function SameBaseline($before,$after){foreach($f in 'ip','routes','dns','services'){$sort=switch($f){ip{'IPAddress'} routes{'DestinationPrefix','InterfaceIndex'} dns{'InterfaceIndex'} services{'Name'}};if((@($before.$f|Sort-Object -Property $sort)|ConvertTo-Json -Depth 6 -Compress) -cne (@($after.$f|Sort-Object -Property $sort)|ConvertTo-Json -Depth 6 -Compress)){throw "Unexpected baseline change: $f"}}}
function OwnedServices {
 $rows=@(Get-CimInstance Win32_Service|Where-Object Name -in $names)
 foreach($s in $rows){if($s.StartName -ne 'LocalSystem' -or -not $s.PathName.StartsWith('"'+$install+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'Unowned client service; stop'} }
 return $rows
}
function AssertStopped {
 $rows=@(OwnedServices);if($rows.Count -ne 5){throw 'Five installed services required'}
 foreach($s in $rows){if($s.State -ne 'Stopped' -or ($s.Name -eq 'KermariaVpnClientUpdater' -and $s.StartMode -ne 'Disabled') -or ($s.Name -ne 'KermariaVpnClientUpdater' -and $s.StartMode -ne 'Manual')){throw 'Empty install service start contract violated'}}
}
function StopOwned {
 $rows=@(OwnedServices)
 foreach($name in @('KermariaVpnClientService','KermariaVpnClientTunnel','KermariaVpnClientTrayManager','KermariaVpnClientPolicy','KermariaVpnClientUpdater')){
  $s=$rows|Where-Object Name -eq $name
  if($s -and $s.State -ne 'Stopped'){Stop-Service $name;(Get-Service $name).WaitForStatus('Stopped',[TimeSpan]::FromSeconds(30))}
 }
}
function MsiRun([string]$Arguments,[string]$Name){$log=Join-Path $EvidenceRoot "$Name.log";$p=Start-Process msiexec.exe -ArgumentList "$Arguments /qn /norestart /l*v $log" -WindowStyle Hidden -PassThru;if(-not $p.WaitForExit(60000)){throw "MSI $Name timeout"};$p.Refresh();if($p.ExitCode -ne 0){throw "MSI $Name exit $($p.ExitCode)"};return $p.ExitCode}
$before=Snapshot;$installed=$false;$taskName=$null
try {
 $code=MsiRun "/i $Msi" 'install';$installed=$true;AssertStopped
 if(Test-Path $data){throw 'MSI created configuration data unexpectedly'}
 Emit 'empty-install' @{msiExit=$code;partOfDomain=$false;receiptSupplied=$false;servicesManualStopped=$true;dataCreated=$false;msiSha256=$ExpectedSha256}
 New-Item -ItemType Directory $data|Out-Null
 & icacls.exe $data /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F'|Out-Null
 if($LASTEXITCODE){throw 'Owned preservation fixture ACL failed'}
 $sentinel=Join-Path $data 'qualification-preservation.txt';[IO.File]::WriteAllText($sentinel,'TEST_ONLY non-business persistence fixture')
 $sentinelHash=(Get-FileHash $sentinel).Hash
 foreach($name in $names|Where-Object{$_ -ne 'KermariaVpnClientUpdater'}){Start-Service $name;(Get-Service $name).WaitForStatus('Running',[TimeSpan]::FromSeconds(20))}
 $probe=Join-Path $EvidenceRoot 'Probe.ps1';$hostExe=Join-Path $install 'host\Kermaria.ServiceHost.exe'
 $body=@'
$ErrorActionPreference='Stop'
$r=$PSScriptRoot
$exe=Join-Path $env:ProgramFiles 'Kermaria VPN\Client\host\Kermaria.ServiceHost.exe'
$p=Start-Process -FilePath $exe -ArgumentList '--inspect-empty-client' -WindowStyle Hidden -Wait -PassThru -RedirectStandardOutput "$r\ipc.json" -RedirectStandardError "$r\ipc.err"
[IO.File]::WriteAllText("$r\ipc-exit.txt",[string]$p.ExitCode)
'@
 [IO.File]::WriteAllText($probe,$body,[Text.UTF8Encoding]::new($false))
 $taskName='KVP-EMPTY-INSTALL-'+[Guid]::NewGuid().ToString('N')
 $action=New-ScheduledTaskAction -Execute (Join-Path $PSHOME 'pwsh.exe') -Argument "-NoProfile -NonInteractive -File $probe"
 Register-ScheduledTask -TaskName $taskName -Action $action -Principal (New-ScheduledTaskPrincipal -UserId SYSTEM -LogonType ServiceAccount -RunLevel Highest)|Out-Null
 Start-ScheduledTask -TaskName $taskName
 $deadline=[DateTime]::UtcNow.AddSeconds(40);while(-not(Test-Path "$EvidenceRoot\ipc-exit.txt") -and [DateTime]::UtcNow -lt $deadline){Start-Sleep -Milliseconds 200}
 if(-not(Test-Path "$EvidenceRoot\ipc-exit.txt") -or [IO.File]::ReadAllText("$EvidenceRoot\ipc-exit.txt") -ne '0'){throw 'Native empty IPC/denial failed'}
 $ipc=[IO.File]::ReadAllText("$EvidenceRoot\ipc.json")|ConvertFrom-Json
 if(-not $ipc.emptyProfiles -or -not $ipc.unknownProfileDenied -or $ipc.state -notin @('Idle','Disconnected')){throw 'Actual IPC did not establish empty and denied state'}
 Emit 'manual-start-empty-ipc' $ipc
 Unregister-ScheduledTask -TaskName $taskName -Confirm:$false;$taskName=$null
 StopOwned
 $code=MsiRun "/fvomus $Msi" 'repair';AssertStopped
 if((Get-FileHash $sentinel).Hash -cne $sentinelHash){throw 'Repair changed preserved data'}
 Emit 'repair' @{msiExit=$code;receiptSupplied=$false;dataPreserved=$true;servicesStopped=$true}
 $code=MsiRun "/x $Msi" 'uninstall';$installed=$false
 if(@(Get-Service $names -ErrorAction SilentlyContinue).Count -or (Get-FileHash $sentinel).Hash -cne $sentinelHash){throw 'Uninstall resource or data preservation failed'}
 SameBaseline $before (Snapshot)
 Emit 'uninstall' @{msiExit=$code;dataPreserved=$true;ownedServicesAbsent=$true;originalNetworkAndServicesUnchanged=$true;windows11LifecycleClaim=$false;os=(Get-CimInstance Win32_OperatingSystem).Caption}
} finally {
 if($taskName){Unregister-ScheduledTask -TaskName $taskName -Confirm:$false}
 if($installed){StopOwned;[void](MsiRun "/x $Msi" 'rollback-owned-product')}
}
