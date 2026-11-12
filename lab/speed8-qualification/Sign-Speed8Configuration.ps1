[CmdletBinding()]
param([Parameter(Mandatory)][string]$DocumentDirectory)
$ErrorActionPreference='Stop'
if ($env:COMPUTERNAME -ne 'KVP-MCTRL-LAB' -or [guid](Get-CimInstance Win32_ComputerSystemProduct).UUID -ne [guid]'28a326a2-2bb1-4480-899e-71825c2b9405') { throw 'CONTROLLER_VM_REQUIRED' }
$pin='0C8BACC480A5A45C9DBCF52F6335456BEB4947038C45BA7EC9900BCEDA99D37B'
$sha=[Security.Cryptography.SHA256]::Create()
try { $certs=@(Get-ChildItem Cert:/LocalMachine/My | Where-Object { ([BitConverter]::ToString($sha.ComputeHash($_.RawData))).Replace('-','') -eq $pin }) }
finally { $sha.Dispose() }
if($certs.Count -ne 1 -or !$certs[0].HasPrivateKey){throw 'EXISTING_CONTROLLER_KEY_REQUIRED'}
$cert=$certs[0]
$hash=[IO.File]::ReadAllText((Join-Path $DocumentDirectory 'profile.sha256')).Trim()
if($hash -cnotmatch '^[A-F0-9]{64}$'){throw 'INVALID_PROFILE_HASH'}
$utf8=[Text.UTF8Encoding]::new($false)
$now=[DateTimeOffset]::UtcNow
$expires=$now.AddMinutes(59)
if($cert.NotAfter.ToUniversalTime() -lt $expires.UtcDateTime){throw 'CERTIFICATE_EXPIRES_BEFORE_POLICY'}
$claims=[ordered]@{Mode='LAB_ONLY';ProfileHash=$hash;Organization='org-lab';Hub='speed8-l3';GuestSmbiosUuid='ad8b4d49-9fc3-420a-885f-636d2980675c';NotBefore=$now.AddMinutes(-1).ToString('O');ExpiresAt=$expires.ToString('O');ControllerSha256=$pin}
$policy=[ordered]@{Mode='LAB_ONLY';GuestUuid='28A326A2-2BB1-4480-899E-71825C2B9405';Organization='org-lab';Hub='speed8-l3';Revision=1;ClientMac='028800000002';PeerMac='028800000001';Port=801;Vlan=88;PeerIp='10.254.88.1';ClientIp='10.254.88.2';ClientSha256='F2BBBD5B73E5D6CE53411AC313B0F373FD34187BC91B0D94B19CE5F76668DCD0';ExpiresAtUnixSeconds=$expires.ToUnixTimeSeconds()}
$rsa=[Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($cert)
$ec=[Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPrivateKey($cert)
if(!$rsa -and !$ec){throw 'CONTROLLER_SIGNING_KEY_REQUIRED'}
function Sign-Data([byte[]]$data) {
    if($rsa){return ,$rsa.SignData($data,[Security.Cryptography.HashAlgorithmName]::SHA256,[Security.Cryptography.RSASignaturePadding]::Pkcs1)}
    return ,$ec.SignData($data,[Security.Cryptography.HashAlgorithmName]::SHA256)
}
try {
    $payload=$utf8.GetBytes(($claims|ConvertTo-Json -Compress))
    $signature=Sign-Data $payload
    $envelope=[ordered]@{Payload=[Convert]::ToBase64String($payload);Signature=[Convert]::ToBase64String($signature)}
    [IO.File]::WriteAllText((Join-Path $DocumentDirectory 'speed8-authorization.json'),($envelope|ConvertTo-Json -Compress),$utf8)
    [IO.File]::WriteAllText((Join-Path $DocumentDirectory 'peer-policy.json'),($policy|ConvertTo-Json -Compress),$utf8)
    foreach($name in @('peer-policy.json','desired.json')) {
        $bytes=[IO.File]::ReadAllBytes((Join-Path $DocumentDirectory $name))
        $sig=Sign-Data $bytes
        [IO.File]::WriteAllBytes((Join-Path $DocumentDirectory ($name+'.sig')),$sig)
    }
} finally { if($rsa){$rsa.Dispose()};if($ec){$ec.Dispose()} }
[IO.File]::WriteAllBytes((Join-Path $DocumentDirectory 'controller.cer'),$cert.RawData)
[pscustomobject]@{mode='LAB_ONLY';controllerSha256=$pin;profileSha256=$hash;expires=$expires.ToString('O');privateKeyExported=$false}
