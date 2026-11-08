param(
    [Parameter(Mandatory)][string]$ManifestPath,
    [Parameter(Mandatory)][string]$SignaturePath,
    [string]$RunDirectory='C:\Users\zhounsah\AppData\Local\KermariaVPN\BuildRuns\rc2-integration-20261107\mission-v2-13'
)
$ErrorActionPreference='Stop'
if(Test-Path -LiteralPath $SignaturePath){throw 'Signature déjà présente.'}
$bytes=[IO.File]::ReadAllBytes($ManifestPath)
if($bytes.Length -gt 4MB){throw 'Manifeste trop grand.'}
$credential=Import-Clixml -LiteralPath (Join-Path $RunDirectory 'private\Server.cred.xml')
$thumb='9D8998402356D0CA68ADFD4A3BF4738328B2E5F4'
$result=Invoke-Command -ComputerName KERMARIA-SRV-01.home.bzh -ArgumentList $credential,$bytes,$thumb -ScriptBlock {
    param($credential,$bytes,$thumb)
    Invoke-Command -VMId '5e5f9cc6-3c44-47db-b4b4-80926b87e78d' -Credential $credential -ArgumentList $bytes,$thumb -ScriptBlock {
        param($bytes,$thumb)
        if($env:COMPUTERNAME -ne 'KVP-V213-SRV'){throw 'Signature hors de la VM candidate.'}
        Add-Type -AssemblyName System.Security
        $cert=Get-Item -LiteralPath ('Cert:\LocalMachine\My\'+$thumb)
        $cms=[Security.Cryptography.Pkcs.SignedCms]::new([Security.Cryptography.Pkcs.ContentInfo]::new([byte[]]$bytes),$true)
        $signer=[Security.Cryptography.Pkcs.CmsSigner]::new($cert);$signer.DigestAlgorithm=[Security.Cryptography.Oid]::new('2.16.840.1.101.3.4.2.1');$signer.IncludeOption=[Security.Cryptography.X509Certificates.X509IncludeOption]::EndCertOnly;$cms.ComputeSignature($signer)
        [Convert]::ToBase64String($cms.Encode())
    }
}
try{Add-Type -AssemblyName System.Security.Cryptography.Pkcs}catch{Add-Type -AssemblyName System.Security}
$signature=[Convert]::FromBase64String($result)
$cms=[Security.Cryptography.Pkcs.SignedCms]::new([Security.Cryptography.Pkcs.ContentInfo]::new($bytes),$true);$cms.Decode($signature);$cms.CheckSignature($true)
if($cms.SignerInfos.Count -ne 1 -or $cms.SignerInfos[0].Certificate.Thumbprint -ne $thumb){throw 'Signataire non conforme.'}
[IO.File]::WriteAllBytes($SignaturePath,$signature)
[pscustomobject]@{manifestSha256=(Get-FileHash -LiteralPath $ManifestPath).Hash;signatureSha256=(Get-FileHash -LiteralPath $SignaturePath).Hash;signer=$thumb;privateKeyExported=$false;signatureVerified=$true}
