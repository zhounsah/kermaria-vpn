$ErrorActionPreference='Stop'
if($env:COMPUTERNAME -notin @('KVP-MCTRL-LAB','KVP-SPEED8-CLI')){throw 'SPEED8_GUEST_REQUIRED'}
$root='C:\LAB_ONLY\speed8-tunnel-20261112'
$p=Start-Process -FilePath "$PSScriptRoot\Speed8WireGuardCompare.exe" -ArgumentList @('LAB_ONLY_HOST_ROUTE',"$PSScriptRoot\wireguard.dll",'600','--peer-file',"$root\wg-session\peer-public.txt") -WorkingDirectory $PSScriptRoot -WindowStyle Hidden -RedirectStandardOutput "$root\wireguard-output.jsonl" -RedirectStandardError "$root\wireguard-error.txt" -PassThru
$null=$p.Handle
$p.Id|Set-Content "$root\wireguard.pid"
$p.WaitForExit()
$p.ExitCode|Set-Content "$root\wireguard.exit"
exit $p.ExitCode
