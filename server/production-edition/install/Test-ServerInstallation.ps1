$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'ServerInstallation.ps1')
# Command planning only. No receipt, SCM mutation, CNG or deployment fixture.
$spec=[pscustomobject]@{schema='kermaria-server-installation-spec-v1';productName='Kermaria VPN';version='1.0.0';tunnelPort=9443;releaseDirectory='C:\Program Files\Kermaria VPN\Server\1.0.0';hostConfig='C:\KvpPreserved\host.json';hostConfigSha256=('a'*64);managementConfig='C:\KvpPreserved\management.json';managementConfigSha256=('b'*64);crl=[pscustomobject]@{path='C:\KvpPreserved\base.crl';issuerCertificatePath='C:\KvpPreserved\issuer.cer';issuerSha256=('c'*64);checkpointPath='C:\KvpPreserved\crl-checkpoint.json';port=9444;renewEnabled=$false}}
$commands=@(Get-KvpInstallationCommands $spec)
if($commands.Count -ne 3 -or $commands[0].name -cne 'KermariaVpnServerCrl' -or $commands[1].name -cne 'KermariaVpnServerEngine' -or $commands[2].name -cne 'KermariaVpnServerManagement'){throw 'Wrong role ordering'}
foreach($command in $commands){if($command.commandLineSha256 -cne (Get-KvpTextHash $command.binaryPath) -or $command.name -match 'Lab|Prod|Test'){throw 'Command binding or visible name wrong'}}
if($commands[0].binaryPath -notmatch 'http://127.0.0.1:9444' -or $commands[0].binaryPath -notmatch '"--Crl:RenewEnabled" "false"'){throw 'CRL scope invalid'}
$rejected=0
function Reject([scriptblock]$Action){try{& $Action|Out-Null}catch{$script:rejected++;return};throw 'Invalid installation plan accepted'}
foreach($port in @(0,443,8443)){ $old=$spec.tunnelPort;$spec.tunnelPort=$port;Reject {Get-KvpInstallationCommands $spec};$spec.tunnelPort=$old }
$old=$spec.crl.port;$spec.crl.port=9443;Reject {Get-KvpInstallationCommands $spec};$spec.crl.port=$old
$spec.crl.renewEnabled=$true;Reject {Get-KvpInstallationCommands $spec};$spec.crl.renewEnabled=$false
$old=$spec.hostConfig;$spec.hostConfig='C:\Program Files\Kermaria VPN\Server\1.0.0\host.json';Reject {Get-KvpInstallationCommands $spec};$spec.hostConfig=$old
$old=$spec.managementConfig;$spec.managementConfig='C:\invalid"argument';Reject {Get-KvpInstallationCommands $spec};$spec.managementConfig=$old
Reject {Assert-KvpLocalPath '\\server\share\config.json'}
$old=$spec.crl.checkpointPath;$spec.crl.checkpointPath=$spec.hostConfig;Reject {Get-KvpInstallationCommands $spec};$spec.crl.checkpointPath=$old
$old=$spec.crl.path;$spec.crl.path='C:\KvpPreserved\private.key';Reject {Get-KvpInstallationCommands $spec};$spec.crl.path=$old
if($rejected -ne 10){throw 'Missing refusal tests'}
'PASS 3 deterministic service commands and10 refusals; no native install, authority or data mutation'
