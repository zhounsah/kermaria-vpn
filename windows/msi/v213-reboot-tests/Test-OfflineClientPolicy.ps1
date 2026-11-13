$ErrorActionPreference = 'Stop'
$source = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'Invoke-ClientMsiOffline.ps1'))
$start = $source.IndexOf('$policyHash = $null'); $end = $source.IndexOf('$msiSignature =', $start)
if ($start -lt 0 -or $end -le $start) { throw 'Bloc de vérification absent' }
$verify = [scriptblock]::Create($source.Substring($start, $end - $start))
$temp = Join-Path ([IO.Path]::GetTempPath()) ('kvp-v213-policy-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $temp | Out-Null
Add-Type -AssemblyName System.Security
$key = [Security.Cryptography.RSA]::Create(2048)
try {
    $request = [Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=V213-Ephemeral-Policy-Test', $key, [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
    $cert = $request.CreateSelfSigned([DateTimeOffset]::UtcNow.AddMinutes(-1), [DateTimeOffset]::UtcNow.AddMinutes(5))
    try {
        $hash = [Security.Cryptography.SHA256]::Create()
        try { $PolicySignerSha256 = [BitConverter]::ToString($hash.ComputeHash($cert.RawData)).Replace('-','') } finally { $hash.Dispose() }
        $Scenario='1641'; $QualificationVmId=[guid]::NewGuid(); $ExpectedMachineName='KVP-TEST'; $ExpectedMsiSha256='A'*64; $ExpectedVersion='0.3.1'
        $PolicyPayloadPath=Join-Path $temp 'policy.txt'; $PolicySignaturePath=Join-Path $temp 'policy.p7s'
        $policy = @('KVP-V213-OFFLINE-1641-1','LAB_ONLY',$QualificationVmId.ToString('D'),$ExpectedMachineName,$ExpectedMsiSha256,$ExpectedVersion,[DateTimeOffset]::UtcNow.AddMinutes(-1).ToString('O'),[DateTimeOffset]::UtcNow.AddMinutes(1).ToString('O'),'') -join "`n"
        $raw = [Text.Encoding]::UTF8.GetBytes($policy); [IO.File]::WriteAllBytes($PolicyPayloadPath,$raw)
        $content=New-Object Security.Cryptography.Pkcs.ContentInfo -ArgumentList (,$raw)
        $cms=New-Object Security.Cryptography.Pkcs.SignedCms -ArgumentList $content,$true
        $cms.ComputeSignature([Security.Cryptography.Pkcs.CmsSigner]::new($cert)); [IO.File]::WriteAllBytes($PolicySignaturePath,$cms.Encode())
        & $verify
        $originalVm=$QualificationVmId; $QualificationVmId=[guid]::NewGuid()
        try { & $verify; throw 'Autre VM acceptée' } catch { if ($_.Exception.Message -eq 'Autre VM acceptée') { throw } }
        $QualificationVmId=$originalVm
        $originalPin=$PolicySignerSha256; $PolicySignerSha256='B'*64
        try { & $verify; throw 'Autre signataire accepté' } catch { if ($_.Exception.Message -eq 'Autre signataire accepté') { throw } }
        $PolicySignerSha256=$originalPin
        [IO.File]::WriteAllText($PolicyPayloadPath,$policy.Replace($ExpectedVersion,'0.3.2'))
        try { & $verify; throw 'Politique altérée acceptée' } catch { if ($_.Exception.Message -eq 'Politique altérée acceptée') { throw } }
        'PASS_V213_OFFLINE_SIGNED_POLICY_TEST_DOUBLES'
    } finally { $cert.Dispose() }
} finally { $key.Dispose() }
