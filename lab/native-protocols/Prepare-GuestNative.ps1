param([Parameter(Mandatory)][ValidateSet('Prepare','Cleanup')][string]$Action, [Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{32}$')][string]$CampaignToken)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$payload = 'C:\LAB_ONLY\payload'
$cfg = Get-Content -LiteralPath (Join-Path $payload 'lab-config.json') -Raw | ConvertFrom-Json
$machine = Get-CimInstance Win32_ComputerSystem
$uuid = [guid](Get-CimInstance Win32_ComputerSystemProduct).UUID
$expectedName=if($cfg.PSObject.Properties.Name -contains 'machineName'){$cfg.machineName}else{'KVP-NATIVE-LAB'}
$kind=if($cfg.PSObject.Properties.Name -contains 'labHypervisor'){$cfg.labHypervisor}else{'QEMU'}
$approved=($kind -ceq 'QEMU' -and $expectedName -ceq 'KVP-NATIVE-LAB' -and ($machine.Manufacturer -match 'QEMU' -or $machine.Model -match 'QEMU')) -or ($kind -ceq 'Hyper-V' -and $expectedName -ceq 'KVP-SPEED8-CLI' -and $machine.Manufacturer -ceq 'Microsoft Corporation' -and $machine.Model -ceq 'Virtual Machine')
if ($env:COMPUTERNAME -cne $expectedName -or !$approved -or $uuid -eq [guid]::Empty -or $uuid -ne [guid]$cfg.machineId -or [Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ne 'S-1-5-18') { throw 'Identité LAB_ONLY refusée.' }
if ($cfg.serverName -cne 'vpn-gw.lab.invalid' -or $cfg.serverAddress -cne '198.18.90.1') { throw 'Passerelle LAB_ONLY invalide.' }
$hosts = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
$tag = '# KERMARIA-NATIVE-LAB-ONLY'
$rule = 'Kermaria Native LAB ONLY ICMP'
$dir = Join-Path $env:ProgramData 'KermariaVpnL3Active'
if ($Action -eq 'Cleanup') {
    $tokenPath = Join-Path $dir 'campaign-token'
    if (-not (Test-Path -LiteralPath $tokenPath) -or [IO.File]::ReadAllText($tokenPath) -cne $CampaignToken) { return }
    if (Test-Path -LiteralPath (Join-Path $dir 'hosts-owned')) {
        $lines = @(Get-Content -LiteralPath $hosts | Where-Object { $_ -cne "198.18.90.1 vpn-gw.lab.invalid $tag" })
        [IO.File]::WriteAllLines($hosts, [string[]]$lines)
        Remove-Item -LiteralPath (Join-Path $dir 'hosts-owned')
    }
    if (Test-Path -LiteralPath (Join-Path $dir 'firewall-owned')) {
        Get-NetFirewallRule -Name $rule -ErrorAction SilentlyContinue | Remove-NetFirewallRule
        Remove-Item -LiteralPath (Join-Path $dir 'firewall-owned')
    }
    return
}
if (Test-Path -LiteralPath $dir) { throw 'Répertoire de campagne déjà présent : refus.' }
$null = New-Item -ItemType Directory -Path $dir
$acl = [Security.AccessControl.DirectorySecurity]::new()
$acl.SetAccessRuleProtection($true,$false)
$admins = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
$acl.SetOwner($admins)
foreach ($sid in @('S-1-5-18','S-1-5-32-544')) { $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new($sid),'FullControl','ContainerInherit,ObjectInherit','None','Allow')) }
Set-Acl -LiteralPath $dir -AclObject $acl
[IO.File]::WriteAllText((Join-Path $dir 'campaign-token'),$CampaignToken)
$expectedMac=if($cfg.PSObject.Properties.Name -contains 'clientTransportMac'){$cfg.clientTransportMac.ToUpperInvariant()}else{'5254004B5650'}
if($expectedMac -cnotmatch '^[0-9A-F]{12}$'){throw 'MAC de laboratoire invalide'}
$adapters = @(Get-NetAdapter | Where-Object { ($_.MacAddress -replace '[:-]','').ToUpperInvariant() -ceq $expectedMac })
if ($adapters.Count -ne 1) { throw 'Carte de laboratoire absente ou ambiguë.' }
$idx = $adapters[0].ifIndex
if (@(Get-NetRoute -InterfaceIndex $idx -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue).Count -ne 0) { throw 'Passerelle par défaut interdite sur la carte de laboratoire.' }
$existingAddresses = @(Get-NetIPAddress -InterfaceIndex $idx -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -notlike '169.254.*' })
if ($existingAddresses.Count -eq 0) { New-NetIPAddress -InterfaceIndex $idx -IPAddress '198.18.90.2' -PrefixLength 30 -AddressFamily IPv4 | Out-Null }
elseif ($existingAddresses.Count -ne 1 -or $existingAddresses[0].IPAddress -cne '198.18.90.2' -or $existingAddresses[0].PrefixLength -ne 30) { throw 'Adresse étrangère au banc : configuration refusée.' }
$existing = @(Get-Content -LiteralPath $hosts | Where-Object { $_ -notmatch '^\s*#' -and $_ -match '(?i)(^|\s)vpn-gw\.lab\.invalid(\s|$)' })
if ($existing.Count -ne 0) { throw 'Entrée hosts préexistante : configuration refusée.' }
[IO.File]::WriteAllText((Join-Path $dir 'hosts-owned'),'LAB_ONLY')
Add-Content -LiteralPath $hosts -Value "198.18.90.1 vpn-gw.lab.invalid $tag"
if (Get-NetFirewallRule -Name $rule -ErrorAction SilentlyContinue) { throw 'Règle de pare-feu déjà présente.' }
New-NetFirewallRule -Name $rule -DisplayName $rule -Direction Inbound -Action Allow -Protocol ICMPv4 -IcmpType 8 -RemoteAddress '10.254.84.1','10.254.85.1','10.254.86.1' -LocalAddress '10.254.84.2','10.254.85.2','10.254.86.2' | Out-Null
[IO.File]::WriteAllText((Join-Path $dir 'firewall-owned'),'LAB_ONLY')
$ca = [Security.Cryptography.X509Certificates.X509Certificate2]::new((Join-Path $payload 'ca.crt'))
if (!(Test-Path "Cert:\LocalMachine\Root\$($ca.Thumbprint)")) { Import-Certificate -FilePath (Join-Path $payload 'ca.crt') -CertStoreLocation Cert:\LocalMachine\Root | Out-Null }
$pfxPass = ConvertTo-SecureString ([IO.File]::ReadAllText((Join-Path $payload 'client-pfx-password.secret')).TrimEnd("`r","`n")) -AsPlainText -Force
Import-PfxCertificate -FilePath (Join-Path $payload 'client.pfx') -CertStoreLocation Cert:\LocalMachine\My -Password $pfxPass | Out-Null
Add-Type -AssemblyName System.Security
foreach ($pair in @(@('wg-client.key','native-wg.key','wireguard'),@('ppp-password.secret','native-ppp.key','l2tp'))) {
    $raw = [IO.File]::ReadAllText((Join-Path $payload $pair[0])).TrimEnd("`r","`n")
    if ($pair[2] -eq 'wireguard') { $clear = [Convert]::FromBase64String($raw); if ($clear.Length -ne 32) { throw 'Clé WireGuard invalide.' } }
    else { $clear = [Text.Encoding]::Unicode.GetBytes($raw) }
    try { $encrypted = [Security.Cryptography.ProtectedData]::Protect($clear,[Text.Encoding]::UTF8.GetBytes('KermariaNative:' + $pair[2]),[Security.Cryptography.DataProtectionScope]::LocalMachine); [IO.File]::WriteAllBytes((Join-Path $dir $pair[1]),$encrypted) } finally { [Array]::Clear($clear,0,$clear.Length) }
}
$rasDirectory = 'C:\LAB_ONLY\ras-profiles'
if(Test-Path -LiteralPath $rasDirectory){throw 'Répertoire PBK de campagne déjà présent'}
New-Item -Path $rasDirectory -ItemType Directory | Out-Null
Set-Acl -LiteralPath $rasDirectory -AclObject $acl
$pbk = Join-Path $payload 'Provisionner-Pbk-Lab.ps1'
$result = foreach ($protocol in @('ikev2','l2tp_ipsec')) { & $pbk -Protocol $protocol -ServerName 'vpn-gw.lab.invalid' -ParentDirectory $rasDirectory -ServiceSid 'S-1-5-18' -ConfirmLab LAB_ONLY }
$result | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $dir 'pbk.json') -Encoding UTF8
