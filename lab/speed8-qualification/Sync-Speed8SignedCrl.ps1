#Requires -RunAsAdministrator
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$guest=$env:COMPUTERNAME
$controller=($guest -eq 'KVP-MCTRL-LAB')
if(!$controller -and $guest -ne 'KVP-SPEED8-CLI'){throw 'WRONG_LAB_GUEST'}
$expectedUuid=if($controller){[guid]'28a326a2-2bb1-4480-899e-71825c2b9405'}else{[guid]'ad8b4d49-9fc3-420a-885f-636d2980675c'}
if([guid](Get-CimInstance Win32_ComputerSystemProduct).UUID -ne $expectedUuid){throw 'WRONG_LAB_UUID'}
$root='C:\LAB_ONLY\kvp-mtls-20261111'
$incoming=Join-Path $root 'incoming'
$state='C:\ProgramData\KermariaVPN\LAB-MTLS-20261111\crl-sync-state'
$statusPath=Join-Path $state 'last-status.json'
$served='C:\Program Files\KermariaVPN\ControlApiLab\wwwroot\crl\adcs-home.txt'
$now=[DateTimeOffset]::UtcNow
$result=[ordered]@{stampUtc=$now.ToString('o');guest=$guest;state='failed';reason='Uninitialized';baseSha256=$null;deltaSha256=$null;sourceAgeMinutes=$null;chainOnline=$false}
try{
 if([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ne 'S-1-5-18'){throw 'SYSTEM_CONTEXT_REQUIRED'}
 $cs=Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
 if($cs.PartOfDomain -or $cs.Model -ne 'Virtual Machine' -or $cs.Manufacturer -ne 'Microsoft Corporation'){
    throw 'NOT_ISOLATED_HYPERV_GUEST'
 }
 $up=@(Get-NetAdapter -ErrorAction Stop |Where-Object {$_.Status -eq 'Up'})
 $mac=if($controller){'00-15-5D-00-D4-6A'}else{'00-15-5D-77-AA-10'}
 $ip=if($controller){'198.18.10.1'}else{'198.18.10.2'}
 $nic=@($up|Where-Object {$_.MacAddress -eq $mac -and $_.InterfaceDescription -like '*Hyper-V*'})
 if($nic.Count -ne 1){throw 'TRANSPORT_NIC_NOT_EXPECTED'}
 foreach($extra in @($up|Where-Object {$_.InterfaceGuid -ne $nic[0].InterfaceGuid})){
    $expected=if($controller){
       $extra.Name -cmatch '^KVP Speed8 LAB [a-f0-9]{32}$' -and
       [guid]($extra.Name.Substring('KVP Speed8 LAB '.Length)) -eq [guid]$extra.InterfaceGuid
    }else{
       $extra.Name -ceq 'Kermaria Speed8 L3' -and [guid]$extra.InterfaceGuid -eq [guid]'3e9ec6e2-401e-603d-e229-72b74eaf3e7d'
    }
    $description=if($controller){'KermariaSpeed8 Tunnel'}else{'Kermaria Managed Tunnel'}
    if(!$expected -or $extra.InterfaceDescription -cne $description){throw 'UNOWNED_EXTRA_NIC'}
    $tunnelIp=if($controller){'10.254.88.1'}else{'10.254.88.2'}
    foreach($a in @(Get-NetIPAddress -AddressFamily IPv4 -InterfaceIndex $extra.ifIndex -ErrorAction Stop)){
       if(!(($a.IPAddress -eq $tunnelIp -and $a.PrefixLength -eq 30) -or $a.IPAddress -like '169.254.*')){throw 'EXTRA_NIC_ADDRESS_NOT_EXPECTED'}
    }
 }
 if(@(Get-NetIPAddress -AddressFamily IPv4 -InterfaceIndex $nic[0].ifIndex |Where-Object {$_.IPAddress -eq $ip -and $_.PrefixLength -eq 24}).Count -ne 1){
    throw 'IP_NOT_EXPECTED'
 }
 if(@(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue).Count -ne 0){
    throw 'DEFAULT_ROUTE_NOT_ALLOWED'
 }
 foreach($dir in @($incoming,$state)){
    if(!(Test-Path -LiteralPath $dir -PathType Container) -or
       ((Get-Item -LiteralPath $dir).Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 -or
       !(Get-Acl $dir).AreAccessRulesProtected){throw ('DIR_NOT_TRUSTED_'+$dir)}
 }
 $f=Join-Path $incoming 'current-feed.json'
 $base=Join-Path $incoming 'current-base.crl'
 $delta=Join-Path $incoming 'current-delta.crl'
 foreach($p in @($f,$base,$delta)){
    if(!(Test-Path -LiteralPath $p -PathType Leaf) -or
       ((Get-Item -LiteralPath $p).Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){
        throw ('FEED_FILE_NOT_PRESENT_OR_REPARSE_'+$p)
    }
 }
 $meta=Get-Content -LiteralPath $f -Raw |ConvertFrom-Json
 if($meta.schema -cne 'kvp-lab-crl-feed-v1' -or $meta.source -cne 'AD_PUBLIC_CDP_TWO_REPLICAS' -or
    $meta.baseSha256 -notmatch '^[A-F0-9]{64}$' -or $meta.deltaSha256 -notmatch '^[A-F0-9]{64}$'){
    throw 'FEED_METADATA_INVALID'
 }
 $fetch=[DateTimeOffset]::Parse($meta.fetchedUtc,[Globalization.CultureInfo]::InvariantCulture)
 $age=($now-$fetch).TotalMinutes
 $result.sourceAgeMinutes=[math]::Round($age,2)
 if($age -lt -5 -or $age -gt 90){throw 'CRL_FETCH_HEARTBEAT_STALE'}
 $baseItem=Get-Item -LiteralPath $base
 $deltaItem=Get-Item -LiteralPath $delta
 if($baseItem.Length -ne [int]$meta.baseLength -or $deltaItem.Length -ne [int]$meta.deltaLength -or
    $baseItem.Length -lt 200 -or $baseItem.Length -gt 16777216 -or
    $deltaItem.Length -lt 200 -or $deltaItem.Length -gt 16777216){throw 'CRL_FILE_LENGTH_INVALID'}
 $baseSha=(Get-FileHash -LiteralPath $base -Algorithm SHA256).Hash
 $deltaSha=(Get-FileHash -LiteralPath $delta -Algorithm SHA256).Hash
 if($baseSha -cne $meta.baseSha256 -or $deltaSha -cne $meta.deltaSha256){throw 'FEED_CRLS_HASH_MISMATCH'}
 $rootFile=Join-Path $root 'public-adcs-srv22-20261111\KERMARIA-SRV-22.home.bzh_home-KERMARIA-SRV-03-CA.crt'
 if((Get-FileHash -LiteralPath $rootFile -Algorithm SHA256).Hash -ne 'FEB7EFCD197400543841FCAD35AECD4E115BC6EBCD2D0098531713A2ECA74319'){
     throw 'PINNED_CA_CERT_MISSING_OR_UNTRUSTED'
 }
 # Fail closed if either list has expired, regardless of the Windows certificate cache.
 foreach($file in @($base,$delta)){
    $data=@(& certutil.exe -dump $file 2>&1)
    if($LASTEXITCODE -ne 0){throw 'CRL_DER_PARSE_FAILED'}
    $text=$data|Out-String
    $match=[regex]::Match($text,'(?m)^\s*NextUpdate[^\d\r\n]{0,32}(\d{1,2}/\d{1,2}/\d{4}\s+\d{1,2}:\d{2})')
    if(!$match.Success){throw 'CRL_NEXTUPDATE_MISSING'}
    $expire=[DateTime]::Parse($match.Groups[1].Value,[Globalization.CultureInfo]::GetCultureInfo('fr-FR'))
    if($expire -le (Get-Date)){throw 'SIGNED_CRL_EXPIRED'}
 }
 # Signed lists are consumed by CryptoAPI, which validates signatures against the pinned CA.
 foreach($file in @($base,$delta)){
   $out=@(& certutil.exe -addstore -f CA $file 2>&1)
   if($LASTEXITCODE -ne 0){throw 'CRL_CACHE_IMPORT_FAILED'}
 }
 $subject=if($controller){'CN=KVP-MCTRL-LAB.lab.home.bzh'}else{'CN=KVP-SPEED8-CLI.lab.home.bzh'}
 $purpose=if($controller){'1.3.6.1.5.5.7.3.1'}else{'1.3.6.1.5.5.7.3.2'}
 # Renewal deliberately retains the old leaf. Select the configured identity,
 # never an arbitrary/newest certificate among subjects with the same CN.
 $bindingPath=if($controller){'C:\ProgramData\KermariaVPN\DEV\ControlApi\service.json'}else{'C:\ProgramData\KermariaVpnL3Active\ManagedAdapters\managed-channel.json'}
 if(((Get-Item -LiteralPath $bindingPath).Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'ACTIVE_CERTIFICATE_BINDING_REPARSE'}
 $binding=Get-Content -LiteralPath $bindingPath -Raw|ConvertFrom-Json
 $pin=if($controller){$binding.machine.serverCertificateSha256}else{$binding.client_certificate_sha256}
 if($pin -notmatch '^[a-fA-F0-9]{64}$'){throw 'ACTIVE_CERTIFICATE_PIN_INVALID'}
 $certs=@(Get-ChildItem Cert:\LocalMachine\My |Where-Object {$_.Subject -eq $subject -and $_.Issuer -like '*home-KERMARIA-SRV-03-CA*' -and $_.GetCertHashString('SHA256') -eq $pin})
 if($certs.Count -ne 1 -or !$certs[0].HasPrivateKey){throw 'LAB_CERTIFICATE_OR_PRIVATE_KEY_MISSING'}
 $rootCert=[Security.Cryptography.X509Certificates.X509Certificate2]::new($rootFile)
 $chain=[Security.Cryptography.X509Certificates.X509Chain]::new()
 $chain.ChainPolicy.RevocationMode=[Security.Cryptography.X509Certificates.X509RevocationMode]::Online
 $chain.ChainPolicy.RevocationFlag=[Security.Cryptography.X509Certificates.X509RevocationFlag]::ExcludeRoot
 $chain.ChainPolicy.VerificationFlags=[Security.Cryptography.X509Certificates.X509VerificationFlags]::NoFlag
 $chain.ChainPolicy.UrlRetrievalTimeout=[TimeSpan]::FromSeconds(2)
 $chain.ChainPolicy.ApplicationPolicy.Add([Security.Cryptography.Oid]::new($purpose))
 $chain.ChainPolicy.ExtraStore.Add($rootCert)
 $ok=$chain.Build($certs[0])
 if(!$ok -or $chain.ChainElements.Count -ne 2 -or
    !([Convert]::ToBase64String($chain.ChainElements[1].Certificate.RawData) -eq [Convert]::ToBase64String($rootCert.RawData))){
    throw 'CERTIFICATE_CHAIN_REVOCATION_OR_CA_INVALID'
 }
 $result.chainOnline=$true
 $result.baseSha256=$baseSha
 $result.deltaSha256=$deltaSha
 if($controller){
    $targetDir=Split-Path $served -Parent
    if(!(Test-Path -LiteralPath $targetDir) -or !(Get-Acl $targetDir).AreAccessRulesProtected){throw 'HTTP_CRL_ROOT_UNTRUSTED'}
    $tmp=Join-Path $targetDir 'adcs-home.txt.tmp'
    if(Test-Path -LiteralPath $tmp){Remove-Item -LiteralPath $tmp -Force -ErrorAction Stop}
    [IO.File]::WriteAllBytes($tmp,[IO.File]::ReadAllBytes($base))
    Move-Item -LiteralPath $tmp -Destination $served -Force -ErrorAction Stop
    $response=Invoke-WebRequest -Uri 'http://127.0.0.1:5088/crl/adcs-home.txt' -UseBasicParsing -TimeoutSec 4 -ErrorAction Stop
    if($response.StatusCode -ne 200 -or $response.RawContentLength -ne $baseItem.Length){
        throw 'LOOPBACK_HTTP_SIGNED_CRL_NOT_AVAILABLE'
    }
 }
 $result.state='ok'
 $result.reason='CRL_BASE_AND_DELTA_IMPORTED_CHAIN_ONLINE'
}catch{
 $result.state='failed'
 $result.reason=$_.Exception.GetType().Name+':'+$_.Exception.Message
 if($controller -and (Test-Path -LiteralPath $served)){
   # Preserve the signed data in incoming; remove only the served copy to fail closed.
   Remove-Item -LiteralPath $served -Force -ErrorAction Stop
 }
}
[IO.File]::WriteAllText($statusPath,($result|ConvertTo-Json -Compress),[Text.UTF8Encoding]::new($false))
if($result.state -ne 'ok'){throw ('KVP_CRL_GUEST_IMPORT_FAILED_'+$result.reason)}
'LAB_CRL_IMPORT=PASS'
'GUEST='+$guest
'FEED_AGE_MINUTES='+$result.sourceAgeMinutes
'CERT_CHAIN_REVOCATION_ONLINE=PASS'
'LOOPBACK_MIRROR='+$(if($controller){'HTTP_200'}else{'NOT_APPLICABLE'})
