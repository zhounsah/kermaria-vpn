[CmdletBinding()]
param([Parameter(Mandatory)][string]$PayloadDirectory)
$ErrorActionPreference='Stop'
if($env:COMPUTERNAME -ne 'KVP-SPEED8-CLI' -or [guid](Get-CimInstance Win32_ComputerSystemProduct).UUID -ne [guid]'ad8b4d49-9fc3-420a-885f-636d2980675c'){throw 'CLIENT_VM_REQUIRED'}
$payload=[IO.Path]::GetFullPath($PayloadDirectory)
if(!$payload.StartsWith('C:\LAB_ONLY\speed8-tunnel-20261112\',[StringComparison]::OrdinalIgnoreCase)){throw 'PAYLOAD_OUTSIDE_LAB'}
$root='C:\ProgramData\KermariaVpnL3Active'
foreach($n in @('Kermaria.Agent.exe','Kermaria.ServiceHost.exe','profiles.json','speed8-authorization.json','controller.cer','wintun.dll')){if(!(Test-Path -LiteralPath (Join-Path $payload $n))){throw "MISSING_$n"}}
if((Get-FileHash (Join-Path $payload 'wintun.dll')).Hash -ne 'E5DA8447DC2C320EDC0FC52FA01885C103DE8C118481F683643CACC3220DAFCE'){throw 'WINTUN_PIN_MISMATCH'}
if((Get-AuthenticodeSignature (Join-Path $payload 'wintun.dll')).Status -ne 'Valid'){throw 'WINTUN_SIGNATURE_INVALID'}
foreach($n in @('profiles.json','speed8-authorization.json')){if(Test-Path -LiteralPath (Join-Path $root $n)){throw "PRESERVE_EXISTING_$n"}}
if(Get-Service KermariaVpnPolicy -ErrorAction SilentlyContinue){throw 'PRESERVE_EXISTING_POLICY_SERVICE'}
$prior=Get-CimInstance Win32_Service -Filter "Name='KermariaVpnTunnel'"
if(!$prior -or $prior.PathName -notlike '*managed-enrollment-20261111*'){throw 'UNEXPECTED_TUNNEL_SERVICE'}
$prior|Select-Object Name,PathName,State,StartMode,ProcessId|ConvertTo-Json|Set-Content -LiteralPath (Join-Path $payload 'service-before.json') -Encoding UTF8
foreach($n in @('profiles.json','speed8-authorization.json')){
    Copy-Item -LiteralPath (Join-Path $payload $n) -Destination (Join-Path $root $n)
    & icacls.exe (Join-Path $root $n) /inheritance:r /grant:r '*S-1-5-18:F' '*S-1-5-32-544:F' | Out-Null
    if($LASTEXITCODE -ne 0){throw 'PROFILE_ACL_FAILED'}
}
Import-Certificate -FilePath (Join-Path $payload 'controller.cer') -CertStoreLocation Cert:/LocalMachine/TrustedPeople | Out-Null
New-Service -Name KermariaVpnPolicy -DisplayName 'Kermaria VPN politique Speed8 LAB_ONLY' -BinaryPathName ('"'+$payload+'\Kermaria.ServiceHost.exe" --role policy') -StartupType Automatic | Out-Null
& sc.exe sidtype KermariaVpnPolicy unrestricted | Out-Null
if($LASTEXITCODE -ne 0){throw 'POLICY_SERVICE_SID_FAILED'}
Start-Service KermariaVpnPolicy
Stop-Service KermariaVpnTunnel
& sc.exe config KermariaVpnTunnel binPath= ('"'+$payload+'\Kermaria.Agent.exe" --service-tunnel') | Out-Null
if($LASTEXITCODE -ne 0){throw 'TUNNEL_CONFIG_FAILED'}
Start-Service KermariaVpnTunnel
Get-CimInstance Win32_Service | Where-Object Name -in 'KermariaVpnTunnel','KermariaVpnPolicy' | Select-Object Name,State,PathName,ProcessId
