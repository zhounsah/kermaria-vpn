[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
$guest=Join-Path $PSScriptRoot '../speed8-qualification/Invoke-Speed8Guest.ps1'
$controller=& $guest -Role Controller -ScriptBlock {
 $p='C:\LAB_ONLY\speed8-tunnel-20261112\rc1-rust-20261113-a1'
 $target='C:\Program Files\KermariaVPN\ControlApiLab'
 $backup=Join-Path $p 'api-binary-before'
 $id=[int](Get-Content "$p\engine.pid")
 $process=Get-Process -Id $id -ErrorAction SilentlyContinue
 if($process){
  if($process.Path -cne "$p\kvp-server-lab.exe"){throw 'ENGINE_OWNER_MISMATCH'}
  [IO.File]::WriteAllBytes("$p\shutdown.request",[byte[]]@(1))
  for($i=0;$i -lt 80;$i++){if(!(Get-Process -Id $id -ErrorAction SilentlyContinue)){break};Start-Sleep -Milliseconds 200}
  if(Get-Process -Id $id -ErrorAction SilentlyContinue){throw 'ENGINE_SHUTDOWN_TIMEOUT'}
 }
 if((Get-ScheduledTask KVP-Speed8-Probe-20261112).State -eq 'Running'){Stop-ScheduledTask KVP-Speed8-Probe-20261112}
 $task=Get-ScheduledTask KVP-RC1-Rust-20261113
 $taskSid=if($task.Principal.UserId -eq 'S-1-5-18'){'S-1-5-18'}else{([Security.Principal.NTAccount]::new($task.Principal.UserId)).Translate([Security.Principal.SecurityIdentifier]).Value}
 if($taskSid -ne 'S-1-5-18' -or $task.Actions.Arguments -cne ('-NoProfile -NonInteractive -File '+$p+'\Run-Speed8Rust.ps1')){throw 'TASK_OWNER_MISMATCH'}
 Unregister-ScheduledTask KVP-RC1-Rust-20261113 -Confirm:$false
 $rule=Get-NetFirewallRule -Name KVP-RC1-Rust-QUIC-20261113 -ErrorAction SilentlyContinue
 if($rule){if(($rule|Get-NetFirewallApplicationFilter).Program -cne ($p+'\kvp-server-lab.exe')){throw 'FIREWALL_OWNER_MISMATCH'};$rule|Remove-NetFirewallRule}
 $manifest=Get-Content (Join-Path $backup 'installed-files.json') -Raw|ConvertFrom-Json
 Stop-Service KermariaVpnControlApiLab
 foreach($f in $manifest){
  $destination=[IO.Path]::GetFullPath((Join-Path $target $f.name))
  if(!$destination.StartsWith($target+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'API_TARGET_OUTSIDE_ROOT'}
  if($f.existed){$source=Join-Path $backup $f.name;if((Get-FileHash $source).Hash -cne $f.oldSha256){throw 'BACKUP_HASH_MISMATCH'};Copy-Item -LiteralPath $source -Destination $destination -Force}
  elseif(Test-Path -LiteralPath $destination){Remove-Item -LiteralPath $destination}
 }
 $configuration='C:\ProgramData\KermariaVPN\DEV\ControlApi\service.json'
 [IO.File]::WriteAllBytes($configuration,[IO.File]::ReadAllBytes("$p\control-api-service.before.json"))
 if((Get-FileHash $configuration).Hash -cne '24141AF7AA72E985CB9E09B5D5484E50B0B760323536C8B9A9ADF06785347A12'){throw 'CONFIGURATION_ROLLBACK_MISMATCH'}
 Start-Service KermariaVpnControlApiLab
 $c=Get-Content $configuration -Raw|ConvertFrom-Json
 $health=Invoke-RestMethod 'http://127.0.0.1:5088/api/v1/health' -Headers @{Authorization='Bearer '+$c.adminToken} -TimeoutSec 10
 $hashFailures=@($manifest|Where-Object {$_.existed -and (Get-FileHash (Join-Path $target $_.name)).Hash -cne $_.oldSha256})
 [pscustomobject]@{role='Controller';mode='LAB_ONLY';os=(Get-CimInstance Win32_OperatingSystem|Select-Object Caption,Version);restoredBinaryFiles=$manifest.Count;binaryHashFailures=$hashFailures.Count;apiSha256=(Get-FileHash "$target\Kermaria.ControlApi.dll").Hash;configurationSha256=(Get-FileHash $configuration).Hash;health=$health;service=(Get-Service KermariaVpnControlApiLab).Status.ToString();hostAddressCount=@(Get-NetIPAddress -IPAddress 10.254.88.1 -ErrorAction SilentlyContinue).Count;hostAdapterCount=@(Get-NetAdapter -IncludeHidden|Where-Object {[guid]$_.InterfaceGuid -eq [guid]'7a91355a-5023-443b-9fec-d71845eb17ab'}).Count;udpListenerCount=@(Get-NetUDPEndpoint -LocalAddress 198.18.10.1 -LocalPort 4438 -ErrorAction SilentlyContinue).Count;privatePolicyJournalPreserved=(Get-FileHash "$p\policy-state").Hash}
}
$client=& $guest -Role Client -ScriptBlock {
 $root='C:\LAB_ONLY\speed8-tunnel-20261112\rc1-client-20261113'
 if((Get-ScheduledTask KVP-Speed8-Probe-20261112).State -eq 'Running'){Stop-ScheduledTask KVP-Speed8-Probe-20261112}
 $authorization='C:\ProgramData\KermariaVpnL3Active\speed8-authorization.json'
 [IO.File]::WriteAllBytes($authorization,[IO.File]::ReadAllBytes((Join-Path $root 'authorization.before.json')))
 $mtu=@(Get-NetIPInterface -InterfaceAlias 'Kermaria Speed8 L3' -AddressFamily IPv4 -ErrorAction SilentlyContinue|Select-Object InterfaceAlias,NlMtu,ConnectionState)
 [pscustomobject]@{role='Client';mode='LAB_ONLY';authorizationSha256=(Get-FileHash $authorization).Hash;profileSha256=(Get-FileHash 'C:\ProgramData\KermariaVpnL3Active\profiles.json').Hash;vpnAddressCount=@(Get-NetIPAddress -IPAddress 10.254.88.2 -ErrorAction SilentlyContinue).Count;vpnRoutes=@(Get-NetRoute -AddressFamily IPv4|Where-Object DestinationPrefix -eq '10.254.88.0/30'|Select-Object DestinationPrefix,InterfaceAlias);defaultRoutes=@(Get-NetRoute -AddressFamily IPv4|Where-Object DestinationPrefix -eq '0.0.0.0/0').Count;mtu=$mtu;services=@(Get-CimInstance Win32_Service|Where-Object Name -like 'KermariaVpn*'|Select-Object Name,State,PathName)}
}
[pscustomobject]@{mode='LAB_ONLY';completedUtc=[DateTimeOffset]::UtcNow.ToString('O');controller=$controller;client=$client}
