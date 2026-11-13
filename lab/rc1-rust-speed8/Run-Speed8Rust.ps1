$ErrorActionPreference='Stop'
if($env:COMPUTERNAME -ne 'KVP-MCTRL-LAB' -or [guid](Get-CimInstance Win32_ComputerSystemProduct).UUID -ne [guid]'28a326a2-2bb1-4480-899e-71825c2b9405' -or (Get-CimInstance Win32_ComputerSystem).PartOfDomain){throw 'CONTROLLER_SCOPE_REQUIRED'}
if([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ne 'S-1-5-18'){throw 'SYSTEM_REQUIRED'}
$manifest=Get-Content (Join-Path $PSScriptRoot 'manifest.json') -Raw|ConvertFrom-Json
foreach($file in $manifest.files){if((Get-FileHash (Join-Path $PSScriptRoot $file.name)).Hash -cne $file.sha256){throw 'PAYLOAD_HASH_MISMATCH'}}
$access=Get-Content (Join-Path $PSScriptRoot 'engine-access.json') -Raw|ConvertFrom-Json
Get-ChildItem Env: | Where-Object Name -like 'KVPN_*' | ForEach-Object { Remove-Item ('Env:'+$_.Name) }
$env:KVPN_LAB_POLICY_ORGANIZATION='org-lab'
$env:KVPN_LAB_POLICY_STATE=Join-Path $PSScriptRoot 'policy-state'
$env:KVPN_LAB_POLICY_JOURNAL_KEY=Join-Path $PSScriptRoot 'journal-key.bin'
$env:KVPN_LAB_ENGINE_TOKEN=$access.engineToken
$env:KVPN_LAB_ENGINE_ORGANIZATION='org-lab'
$env:KVPN_LAB_ENGINE_PORT='5598'
$env:KVPN_LAB_CONTROL_TOKEN=$access.controlToken
$env:KVPN_LAB_CONTROL_ORGANIZATION='org-lab'
$env:KVPN_LAB_CONTROL_JOURNAL=Join-Path $PSScriptRoot 'control-journal'
$env:KVPN_LAB_REQUIRE_CLIENT_CRL='LAB_ONLY'
$env:KVPN_LAB_CLIENT_CRL='C:\LAB_ONLY\kvp-mtls-20261111\incoming\current-base.crl'
$env:KVPN_LAB_ALLOWED_PEERS='198.18.10.2'
$env:KVPN_LAB_LISTENERS_FILE=Join-Path $PSScriptRoot 'listeners.json'
$env:KVPN_LAB_WINDOWS_ALPN='LAB_ONLY'
$env:KVPN_LAB_WINDOWS_HOST_PORT=Join-Path $PSScriptRoot 'host-port.json'
$env:KVPN_LAB_SHUTDOWN_FILE=Join-Path $PSScriptRoot 'shutdown.request'
if(Test-Path -LiteralPath $env:KVPN_LAB_SHUTDOWN_FILE){Remove-Item -LiteralPath $env:KVPN_LAB_SHUTDOWN_FILE}
$arguments=@('198.18.10.1:4438',(Join-Path $PSScriptRoot 'server.der'),'cng:0C8BACC480A5A45C9DBCF52F6335456BEB4947038C45BA7EC9900BCEDA99D37B',(Join-Path $PSScriptRoot 'ca.der'),(Join-Path $PSScriptRoot 'policy.json'),(Join-Path $PSScriptRoot 'policy.sig'),(Join-Path $PSScriptRoot 'policy-public.bin'))
$p=Start-Process -FilePath (Join-Path $PSScriptRoot 'kvp-server-lab.exe') -ArgumentList $arguments -WorkingDirectory $PSScriptRoot -WindowStyle Hidden -RedirectStandardOutput (Join-Path $PSScriptRoot 'engine-output.jsonl') -RedirectStandardError (Join-Path $PSScriptRoot 'engine-error.jsonl') -PassThru
$null=$p.Handle
$p.Id|Set-Content (Join-Path $PSScriptRoot 'engine.pid')
$p.WaitForExit()
$p.ExitCode|Set-Content (Join-Path $PSScriptRoot 'engine.exit')
exit $p.ExitCode
