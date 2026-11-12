$ErrorActionPreference='Stop'
if($env:COMPUTERNAME -ne 'KVP-MCTRL-LAB'){throw 'CONTROLLER_REQUIRED'}
$root='C:\LAB_ONLY\speed8-tunnel-20261112'
$p=Start-Process -FilePath "$PSScriptRoot\Speed8Peer.exe" -ArgumentList @('LAB_ONLY',"$root\config-v2\peer-policy.json","$root\config-v2\peer-policy.json.sig","$PSScriptRoot\wintun.dll") -WorkingDirectory $PSScriptRoot -WindowStyle Hidden -RedirectStandardOutput "$root\peer-output.jsonl" -RedirectStandardError "$root\peer-error.txt" -PassThru
$null=$p.Handle
$p.Id|Set-Content "$root\peer.pid"
$p.WaitForExit()
$p.ExitCode|Set-Content "$root\peer.exit"
exit $p.ExitCode
