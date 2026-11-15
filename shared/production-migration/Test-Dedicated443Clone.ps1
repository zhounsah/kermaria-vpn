param([Parameter(Mandatory)][string]$ExpectedCloneName,[Parameter(Mandatory)][string]$ExpectedCloneUuid,
 [Parameter(Mandatory)][string]$DedicatedAddress,[Parameter(Mandatory)][string]$OutputPath)
$ErrorActionPreference='Stop'
# A qualification probe, not network provisioning. It cannot run on either PROD target.
if($env:COMPUTERNAME -in @('RDC-07','KERMARIA-SRV-25') -or $ExpectedCloneName -notmatch '^KVP-PROD-QUAL-[A-Za-z0-9-]+$' -or $env:COMPUTERNAME -ine $ExpectedCloneName){throw 'Explicit isolated qualification clone required; production hosts refused.'}
$system=Get-CimInstance Win32_ComputerSystemProduct
if($system.UUID -ine $ExpectedCloneUuid){throw 'Clone UUID mismatch.'}
$ip=[Net.IPAddress]::Parse($DedicatedAddress)
if($ip.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork -or [Net.IPAddress]::IsLoopback($ip) -or $ip.Equals([Net.IPAddress]::Any)){throw 'Dedicated assigned IPv4 required.'}
if(-not (Get-NetIPAddress -AddressFamily IPv4|Where-Object {$_.IPAddress -ceq $DedicatedAddress})){throw 'IP must be assigned separately; probe never changes addresses.'}
$protected=@('RemoteAccess','SstpSvc','W3SVC','WAS')
function Snapshot { @($protected|ForEach-Object {$service=Get-Service -Name $_ -ErrorAction SilentlyContinue;if($service){[ordered]@{name=$_.ToString();status=$service.Status.ToString()}}}) }
$before=Snapshot
$iplisten=(& "$env:windir/System32/netsh.exe" http show iplisten 2>&1|Out-String)
if($LASTEXITCODE -ne 0){throw 'Cannot read HTTP.sys iplisten.'}
$listeners=@(Get-NetTCPConnection -State Listen|Where-Object {$_.LocalPort -eq 443}|ForEach-Object {[ordered]@{address=$_.LocalAddress;pid=$_.OwningProcess}})
$server=[Net.Sockets.TcpListener]::new($ip,443);$server.ExclusiveAddressUse=$true
$bound=$false;$failure=''
try{$server.Start();$bound=$true}catch{$failure=$_.Exception.GetType().Name}finally{$server.Stop()}
$after=Snapshot
$same=($before|ConvertTo-Json -Depth 4 -Compress) -ceq ($after|ConvertTo-Json -Depth 4 -Compress)
if(-not $same){throw 'Protected service states changed during clone probe; qualification failed.'}
[ordered]@{schema='kermaria-tcp443-clone-probe-v1';scope='native_isolated_clone_port_probe';clone=$env:COMPUTERNAME;cloneUuid=$system.UUID;address=$DedicatedAddress;port=443;exclusiveBindSucceeded=$bound;bindFailureType=$failure;listenersBefore=$listeners;iplistenReadOnly=$iplisten;protectedServicesUnchanged=$same;networkSettingsChanged=$false;servicesStopped=$false;sstpTrafficNotQualified=$true;tlsPolicyOrVpnNotQualified=$true;productionGo=$false}|ConvertTo-Json -Depth 6|Set-Content -LiteralPath $OutputPath -Encoding utf8
if(-not $bound){throw 'Dedicated TCP443 unavailable. Do not stop SSTP/HTTP.sys; qualify a revised coexistence design.'}
'Dedicated TCP443 bound on isolated clone; no service/network settings changed. SSTP traffic/TLS qualification still required.'
