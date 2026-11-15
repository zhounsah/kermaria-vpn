param([Parameter(Mandatory)][ValidateSet('client','server')][string]$Edition,[Parameter(Mandatory)][string]$OutputPath)
$ErrorActionPreference='Stop'
if($Edition -eq 'client' -and $env:COMPUTERNAME -ine 'RDC-07'){throw 'Client preflight target mismatch.'}
if($Edition -eq 'server' -and $env:COMPUTERNAME -ine 'KERMARIA-SRV-25'){throw 'Server preflight target mismatch.'}
$names=if($Edition -eq 'client'){@('KermariaVpnService','KermariaVpnPolicy','KermariaVpnTrayManager','KermariaVpnTunnel','KermariaVpnUpdater')}else{@('KermariaVpnControlApiCandidate','KermariaVpnControlApiProdStandby','KermariaVpnCrlCandidate','KermariaVpnQuicL3Active','KermariaVpnNativeGateway','KermariaVpnNativeGatewayCandidate','KermariaVpnGatewayBeta')}
$services=@(foreach($name in $names){
 $service=Get-CimInstance Win32_Service -Filter ("Name='"+$name+"'")
 if(-not $service){continue}
 $key=Get-ItemProperty -LiteralPath ('HKLM:/SYSTEM/CurrentControlSet/Services/'+$name)
 $registry=[Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Services\'+$name)
 try{$raw=[string]$registry.GetValue('ImagePath',$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)}finally{$registry.Dispose()}
 $image=if($raw.StartsWith('"')){($raw -split '"')[1]}elseif($raw -match '^(.+?\.exe)(?:\s|$)'){$Matches[1]}else{''}
 [ordered]@{name=$name;state=$service.State;startMode=$service.StartMode;account=$service.StartName;executable=$image;commandLineSha256=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($raw)));rawCommandLineExported=$false;binaryExists=(Test-Path -LiteralPath $image -PathType Leaf)}
})
$ports=@(Get-NetTCPConnection -State Listen -ErrorAction Stop|Where-Object {$_.LocalPort -in @(443,8443,9443)}|ForEach-Object {[ordered]@{address=$_.LocalAddress;port=$_.LocalPort;pid=$_.OwningProcess}})
$protected=@(Get-CimInstance Win32_Service|Where-Object {$_.Name -in @('RemoteAccess','SstpSvc','W3SVC','HTTP','WAS','IISADMIN') -or $_.DisplayName -like '*SoftEther*'}|ForEach-Object {[ordered]@{name=$_.Name;state=$_.State;mayMutate=$false}})
$allKermaria=@(Get-CimInstance Win32_Service -ErrorAction Stop | Where-Object {$_.Name -like 'Kermaria*'} | ForEach-Object {$_.Name})
if(-not('Kermaria.ProductionMigration.MsiProductInventory' -as [type])){Add-Type -Path (Join-Path $PSScriptRoot 'Guard/NativeMsiInventory.cs')}
$products=@([Kermaria.ProductionMigration.MsiProductInventory]::Read())
$os=Get-CimInstance Win32_OperatingSystem
[ordered]@{schema='kermaria-migration-inventory-v1';target=$env:COMPUTERNAME;edition=$Edition;capturedAtUtc=[DateTime]::UtcNow.ToString('o');os=$os.Caption;build=$os.BuildNumber;readOnly=$true;services=$services;allKermariaServiceNames=$allKermaria;registeredKermariaMsi=$products;msiDetectionScope='MsiEnumProductsExW all users and all contexts; MsiGetProductInfoExW; no repair/uninstall';protectedServices=$protected;listeners=$ports;restoreBackupVerified=$false;privateKeysExported=$false;productionGo=$false}|ConvertTo-Json -Depth 7|Set-Content -LiteralPath $OutputPath -Encoding utf8
'Read-only inventory recorded. No services, network, data or keys changed.'
