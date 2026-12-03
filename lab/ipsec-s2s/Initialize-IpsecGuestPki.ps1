param([ValidateSet('Initialize','Issue','Publish','Verify')][string]$Step)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$base = 'C:\ProgramData\KermariaIPsec-S2S-PKI'
$tool = 'C:\KVP-IPSEC-S2S-LAB\Kermaria.Pki.exe'
$serverName = 'vpn.ipsec-lab.test'
$crlUrl = 'http://10.245.30.1:8085/lab.crl'
$root = Join-Path $base 'lab-root.der'
$state = Join-Path $base 'lab-authority.json'
$crl = Join-Path $base 'lab.crl'
$leaf = Join-Path $base 'lab-server.pem'
function Invoke-Pki([string[]]$Arguments) {
    & $tool @Arguments
    if ($LASTEXITCODE -ne 0) { throw "PKI command failed with $LASTEXITCODE; inspect partial state." }
}
function New-Id { [guid]::NewGuid().ToString('D') }
if ($env:COMPUTERNAME -cne 'KVP-S2S-WIN') { throw 'Unexpected guest.' }
if (@(Get-NetIPAddress -AddressFamily IPv4 -IPAddress '10.245.30.1' -ErrorAction SilentlyContinue).Count -ne 1) { throw 'Expected transport address is unavailable.' }
if ($Step -eq 'Initialize') {
    if (Test-Path -LiteralPath $base) { throw 'Authority directory already exists; inspect it.' }
    New-Item -ItemType Directory -Path $base -ErrorAction Stop | Out-Null
    & icacls.exe $base /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Could not protect authority directory.' }
    Invoke-Pki @('init','--profile','PREPRODUCTION_CANDIDATE','--key-name','Kermaria-IPsec-S2S-CA',
        '--cn','Kermaria IPsec S2S Test CA','--days','365','--out',$root,'--audit-out',(Join-Path $base 'init-audit.jsonl'),'--operation-id',(New-Id))
    $pin = (Get-FileHash -LiteralPath $root -Algorithm SHA256).Hash
    Invoke-Pki @('configure','--profile','PREPRODUCTION_CANDIDATE','--state',$state,'--issuer-sha256',$pin,
        '--crl-path',$crl,'--crl-url',$crlUrl,'--crl-hours','72','--operation-id',(New-Id))
    Invoke-Pki @('renew','--state',$state,'--operation-id',(New-Id))
    Invoke-Pki @('verify-crl','--issuer',$root,'--issuer-sha256',$pin,'--crl',$crl)
    $inf = @'
[Version]
Signature="$Windows NT$"
[NewRequest]
Subject = "CN=vpn.ipsec-lab.test"
KeyAlgorithm = ECDSA_P256
ProviderName = "Microsoft Software Key Storage Provider"
MachineKeySet = TRUE
Exportable = FALSE
KeyUsage = 0x80
RequestType = PKCS10
'@
    [IO.File]::WriteAllText((Join-Path $base 'server.inf'),$inf,[Text.Encoding]::ASCII)
    & certreq.exe -new -machine (Join-Path $base 'server.inf') (Join-Path $base 'server.req')
    if ($LASTEXITCODE -ne 0) { throw 'CSR creation failed; inspect request and key.' }
    $text = [IO.File]::ReadAllText((Join-Path $base 'server.req'))
    $encoded = $text -replace '-----BEGIN (NEW )?CERTIFICATE REQUEST-----','' -replace '-----END (NEW )?CERTIFICATE REQUEST-----','' -replace '\s',''
    $der = [Convert]::FromBase64String($encoded)
    $pem = "-----BEGIN CERTIFICATE REQUEST-----`n" + [Convert]::ToBase64String($der,'InsertLineBreaks') + "`n-----END CERTIFICATE REQUEST-----`n"
    [IO.File]::WriteAllText((Join-Path $base 'server.csr.pem'),$pem,[Text.Encoding]::ASCII)
    [pscustomobject]@{step=$Step;rootSha256=$pin;csrSha256=(Get-FileHash (Join-Path $base 'server.csr.pem')).Hash;crlSha256=(Get-FileHash $crl).Hash}
}
if ($Step -eq 'Issue') {
    $pin = (Get-FileHash -LiteralPath $root -Algorithm SHA256).Hash
    Invoke-Pki @('verify-crl','--issuer',$root,'--issuer-sha256',$pin,'--crl',$crl)
    $compatibleCsr = Join-Path $base 'server-cng.csr.pem'
    Invoke-Pki @('csr','--key-name','Kermaria-IPsec-S2S-SERVER','--cn',$serverName,'--out',$compatibleCsr)
    Invoke-Pki @('issue','--state',$state,'--operation-id',(New-Id),'--csr',$compatibleCsr,
        '--out',$leaf,'--kind','server','--subject-cn',$serverName,'--sans',$serverName,'--days','30')
    $encoded = [IO.File]::ReadAllText($leaf) -replace '-----BEGIN CERTIFICATE-----','' -replace '-----END CERTIFICATE-----','' -replace '\s',''
    $certPath = Join-Path $base 'lab-server.cer'
    [IO.File]::WriteAllBytes($certPath,[Convert]::FromBase64String($encoded))
    & certutil.exe -addstore Root $root
    if ($LASTEXITCODE -ne 0) { throw 'Test root trust installation failed.' }
    [pscustomobject]@{step=$Step;rootSha256=$pin;serverSha256=(Get-FileHash $certPath).Hash}
}
if ($Step -eq 'Publish') {
    $serviceName = 'KermariaIpsecS2SCrl'
    if (Get-Service -Name $serviceName -ErrorAction SilentlyContinue) { throw 'CRL service already exists; inspect it.' }
    if (Get-NetTCPConnection -LocalPort 8085 -ErrorAction SilentlyContinue) { throw 'Port 8085 is occupied.' }
    if (Get-NetFirewallRule -Name 'KermariaIpsecS2SCrl8085' -ErrorAction SilentlyContinue) { throw 'CRL firewall rule already exists.' }
    $pin = (Get-FileHash -LiteralPath $root -Algorithm SHA256).Hash
    $exe = 'C:\KVP-IPSEC-S2S-LAB\CrlService.exe'
    $binary = '"' + $exe + '" --urls http://10.245.30.1:8085 --Crl:ServiceName ' + $serviceName +
        ' --Crl:Route /lab.crl --Crl:Path "' + $crl + '" --Crl:IssuerCertificatePath "' + $root +
        '" --Crl:IssuerSha256 ' + $pin + ' --Crl:CheckpointPath "' + (Join-Path $base 'crl-checkpoint.json') + '" --Crl:RenewWarningHours 24'
    New-NetFirewallRule -Name 'KermariaIpsecS2SCrl8085' -DisplayName 'Kermaria IPsec S2S CRL' -Direction Inbound -Action Allow -Protocol TCP -LocalAddress '10.245.30.1' -LocalPort 8085 -RemoteAddress '10.245.30.0/24' -Profile Any | Out-Null
    New-Service -Name $serviceName -BinaryPathName $binary -DisplayName 'Kermaria IPsec S2S CRL' -StartupType Automatic | Out-Null
    Start-Service -Name $serviceName
    (Get-Service -Name $serviceName).WaitForStatus('Running',[TimeSpan]::FromSeconds(30))
    [pscustomobject]@{step=$Step;service=(Get-Service $serviceName).Status.ToString();url=$crlUrl}
}
if ($Step -eq 'Verify') {
    $pin = (Get-FileHash -LiteralPath $root -Algorithm SHA256).Hash
    Invoke-Pki @('verify-crl','--issuer',$root,'--issuer-sha256',$pin,'--crl',$crl)
    $response = Invoke-WebRequest -UseBasicParsing -Uri $crlUrl -TimeoutSec 15
    $received = [Security.Cryptography.SHA256]::Create().ComputeHash($response.Content)
    $receivedHash = ([BitConverter]::ToString($received)).Replace('-','')
    if ($response.StatusCode -ne 200 -or $receivedHash -cne (Get-FileHash $crl).Hash) { throw 'HTTP CRL differs from the signed CRL.' }
    Invoke-Pki @('bootstrap-accept','--key-name','Kermaria-IPsec-S2S-SERVER','--certificate',$leaf,'--issuer',$root,
        '--issuer-sha256',$pin,'--crl-url',$crlUrl,'--crl-state',(Join-Path $base 'bootstrap-checkpoint.json'),'--kind','server')
    & certutil.exe -verify -urlfetch (Join-Path $base 'lab-server.cer')
    if ($LASTEXITCODE -ne 0) { throw 'Certificate chain or online revocation verification failed.' }
    $expected = New-Object Security.Cryptography.X509Certificates.X509Certificate2((Join-Path $base 'lab-server.cer'))
    $installed = Get-Item -LiteralPath ('Cert:\LocalMachine\My\' + $expected.Thumbprint)
    if (-not $installed.HasPrivateKey) { throw 'Installed certificate has no private key.' }
    $key = [Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPrivateKey($installed)
    try {
        if ($key -isnot [Security.Cryptography.ECDsaCng] -or $key.Key.ExportPolicy -ne [Security.Cryptography.CngExportPolicies]::None) { throw 'Server CNG key is exportable or unavailable.' }
        $keyPolicy = $key.Key.ExportPolicy.ToString()
    } finally { $key.Dispose() }
    [pscustomobject]@{step=$Step;rootSha256=$pin;serverSha256=(Get-FileHash (Join-Path $base 'lab-server.cer')).Hash;crlSha256=$receivedHash;http=$response.StatusCode;serverKeyExportPolicy=$keyPolicy;service=(Get-Service KermariaIpsecS2SCrl).Status.ToString()}
}
