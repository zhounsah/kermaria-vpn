$ErrorActionPreference='Stop'
$cred=Import-Clixml -LiteralPath (Join-Path (Join-Path $env:LOCALAPPDATA 'KermariaVPN') 'KVPC2Disposable.cred.xml')
$result=Invoke-Command -ComputerName 'KERMARIA-SRV-01.home.bzh' -ArgumentList $cred -ScriptBlock {
param($cred)
$ErrorActionPreference='Stop'
$v=Get-VM -Id ([guid]'69cc8775-23ae-4651-90e7-1804cf8ad68b')
$sw=Get-VMSwitch -Id ([guid]'f0e42b40-096d-4807-aa63-e3dc077f5a96')
if($env:COMPUTERNAME -ne 'KERMARIA-SRV-01' -or $v.Name -cne 'KVP-P10D-C2-DISPOSABLE-20261104' -or $v.State -ne 'Running' -or $sw.SwitchType -ne 'Private' -or @(Get-VMNetworkAdapter -VM $v | Where-Object SwitchId -eq $sw.Id).Count -ne 1){throw 'Isolation mismatch'}
Invoke-Command -VMId $v.Id -Credential $cred -ArgumentList ([string]$v.Id),$v.Name,([string]$v.State),([string]$sw.Id),([string]$sw.SwitchType) -ScriptBlock {
param($vmId,$vmName,$vmState,$switchId,$switchType)
$ErrorActionPreference='Stop'
$taskName='KVP-WPF-8e3fa15-20261105'
$exe='C:\LAB_ONLY\KVP-WPF-8e3fa15-20261105\package\Kermaria.Client.exe'
$dll='C:\LAB_ONLY\KVP-WPF-8e3fa15-20261105\package\Kermaria.Client.dll'
$s=Get-CimInstance Win32_Service -Filter "Name='KermariaVpnLabAgent'"
$nic=@(Get-NetAdapter -IncludeHidden | Where-Object InterfaceDescription -like 'Kermaria*')
$session=@(quser 2>$null | Where-Object {$_ -match '(?i)kvpc2admin\s+console\s+1\s+Actif'})
$old=@(Get-CimInstance Win32_Process -Filter "Name='Kermaria.Client.exe'")
if($old.Count -ne 1 -or $old[0].ProcessId -ne 7804 -or $old[0].SessionId -ne 1 -or $old[0].ExecutablePath -cne 'C:\LAB_ONLY\KVP-WPF-1c75516-20261105\package\Kermaria.Client.exe'){throw 'Ancien client inattendu'}
if($env:COMPUTERNAME -cne 'KVP-P10D-C2' -or $s.State -ne 'Running' -or $s.StartName -ne 'LocalSystem' -or $nic.Count -ne 1 -or $nic[0].Status -ne 'Disconnected' -or $session.Count -ne 1 -or (Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue) -or (Get-FileHash $exe).Hash -cne 'A599AB02B0B423C494D556B79269E73F68D85B287695A227DF9112314196B90C' -or (Get-FileHash $dll).Hash -cne 'A19F8842FF1276D2186A2DDEC604691E94C5F9A15EF6882553E673831895585D'){throw 'Launch preflight mismatch'}
$sid=(New-Object Security.Principal.NTAccount("$env:COMPUTERNAME\KvpC2Admin")).Translate([Security.Principal.SecurityIdentifier]).Value
$p=Get-Content -Raw 'C:\ProgramData\KermariaVPN\MVP-20261104-1615\profiles.json' | ConvertFrom-Json
if(@($p.Profiles | Where-Object {$_.Id -ceq 'c2-lab' -and $_.AuthorizedSids -contains $sid}).Count -ne 1){throw 'SID non autorisé'}
Stop-Process -Id $old[0].ProcessId -ErrorAction Stop
Start-Sleep -Seconds 2
if(@(Get-CimInstance Win32_Process -Filter "Name='Kermaria.Client.exe'").Count -ne 0){throw 'Ancien client encore actif'}
$action=New-ScheduledTaskAction -Execute $exe -WorkingDirectory (Split-Path $exe)
$principal=New-ScheduledTaskPrincipal -UserId "$env:COMPUTERNAME\KvpC2Admin" -LogonType Interactive -RunLevel Limited
$settings=New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -ExecutionTimeLimit ([timespan]::Zero)
Register-ScheduledTask -TaskName $taskName -Action $action -Principal $principal -Settings $settings -ErrorAction Stop | Out-Null
$t=Get-ScheduledTask -TaskName $taskName
$triggers=@($t.Triggers | Where-Object { $null -ne $_ })
$actions=@($t.Actions | Where-Object { $null -ne $_ })
$taskSid=(New-Object Security.Principal.NTAccount($t.Principal.UserId)).Translate([Security.Principal.SecurityIdentifier]).Value
$s=Get-CimInstance Win32_Service -Filter "Name='KermariaVpnLabAgent'"
$nic=@(Get-NetAdapter -IncludeHidden | Where-Object InterfaceDescription -like 'Kermaria*')
$proof=[pscustomobject]@{Phase='BeforeStart';Utc=[datetime]::UtcNow.ToString('o');VMId=$vmId;VMName=$vmName;VMState=$vmState;SwitchId=$switchId;SwitchType=$switchType;Guest=$env:COMPUTERNAME;Task=$taskName;TaskState=[string]$t.State;TriggerCount=$triggers.Count;ActionCount=$actions.Count;Action=if($actions.Count -eq 1){$actions[0].Execute};Arguments=if($actions.Count -eq 1){$actions[0].Arguments};WorkingDirectory=if($actions.Count -eq 1){$actions[0].WorkingDirectory};Principal=$t.Principal.UserId;PrincipalSid=$taskSid;AuthorizedSid=$sid;LogonType=[string]$t.Principal.LogonType;RunLevel=[string]$t.Principal.RunLevel;ExeHash=(Get-FileHash $exe).Hash;DllHash=(Get-FileHash $dll).Hash;ServiceState=$s.State;ServiceAccount=$s.StartName;ServicePid=$s.ProcessId;MiniportCount=$nic.Count;Miniport=if($nic.Count -eq 1){$nic[0].Status}}
Write-Output $proof
if($triggers.Count -ne 0 -or $actions.Count -ne 1 -or $actions[0].Execute -cne $exe -or -not [string]::IsNullOrEmpty($actions[0].Arguments) -or $actions[0].WorkingDirectory -cne (Split-Path $exe) -or $taskSid -cne $sid -or $t.Principal.LogonType -ne 'Interactive' -or $t.Principal.RunLevel -ne 'Limited' -or $t.State -ne 'Ready' -or $proof.ExeHash -cne 'A599AB02B0B423C494D556B79269E73F68D85B287695A227DF9112314196B90C' -or $proof.DllHash -cne 'A19F8842FF1276D2186A2DDEC604691E94C5F9A15EF6882553E673831895585D' -or $s.State -ne 'Running' -or $s.StartName -ne 'LocalSystem' -or $nic.Count -ne 1 -or $nic[0].Status -ne 'Disconnected'){throw 'Task mismatch before start'}
Start-ScheduledTask -TaskName $taskName -ErrorAction Stop
Start-Sleep -Seconds 5
$proc=@(Get-CimInstance Win32_Process -Filter "Name='Kermaria.Client.exe'" | Where-Object ExecutablePath -eq $exe)
$t=Get-ScheduledTask -TaskName $taskName
$ti=Get-ScheduledTaskInfo -TaskName $taskName
if($proc.Count -ne 1 -or $proc[0].SessionId -ne 1){throw "Expected one WPF process in session 1; found $($proc.Count)"}
$owner=Invoke-CimMethod -InputObject $proc[0] -MethodName GetOwner
if($owner.User -ine 'KvpC2Admin'){throw 'Unexpected process owner'}
[pscustomobject]@{Phase='AfterStart';Utc=[datetime]::UtcNow.ToString('o');Task=$taskName;TaskState=[string]$t.State;Triggers=@($t.Triggers | Where-Object { $null -ne $_ }).Count;Principal=$t.Principal.UserId;LogonType=[string]$t.Principal.LogonType;RunLevel=[string]$t.Principal.RunLevel;LastTaskResult=$ti.LastTaskResult;ProcessId=$proc[0].ProcessId;SessionId=$proc[0].SessionId;Owner=$owner.User;Executable=$exe;ExeHash=(Get-FileHash $exe).Hash;DllHash=(Get-FileHash $dll).Hash;ServicePid=$s.ProcessId;Miniport=$nic[0].Status}
}
}
$result | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath 'lab/evidence/wpf-reprise-20261105/launch-8e3fa15-result.json' -Encoding utf8
$result | ConvertTo-Json -Depth 5
