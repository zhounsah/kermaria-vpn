#requires -Version 7.2
$ErrorActionPreference='Stop'
$root=(Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '../..')).Path
. (Join-Path $root 'server/control-api/prod-standby-package/CodeSigningCertificate.ps1')
$path='Cert:\CurrentUser\My\'+('A'*40)
function Expect-Fixture($fixture,[string]$expected){
 try {
  & {
   param($candidate,$candidatePath)
   function Get-Item { [CmdletBinding()]param([string]$LiteralPath) return $candidate }
   Get-KermariaCodeSigningCertificate -CertificatePath $candidatePath | Out-Null
  } $fixture $path
 } catch { if($_.Exception.Message -like "*$expected*"){return}; throw }
 throw "Expected certificate refusal: $expected"
}
$now=Get-Date
Expect-Fixture ([pscustomobject]@{HasPrivateKey=$false;NotBefore=$now.AddDays(-1);NotAfter=$now.AddDays(1)}) 'sans clé privée'
Expect-Fixture ([pscustomobject]@{HasPrivateKey=$true;NotBefore=$now.AddDays(-2);NotAfter=$now.AddDays(-1)}) 'hors validité'
Expect-Fixture ([pscustomobject]@{HasPrivateKey=$true;NotBefore=$now.AddDays(-1);NotAfter=$now.AddDays(1);EnhancedKeyUsageList=@()}) 'signature de code'
$rsa=[Security.Cryptography.RSA]::Create(2048)
try {
 $request=[Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=Untrusted isolated fixture '+[guid]::NewGuid().ToString('N'),$rsa,[Security.Cryptography.HashAlgorithmName]::SHA256,[Security.Cryptography.RSASignaturePadding]::Pkcs1)
 $oids=[Security.Cryptography.OidCollection]::new(); [void]$oids.Add([Security.Cryptography.Oid]::new('1.3.6.1.5.5.7.3.3'))
 $request.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]::new($oids,$true))
 $certificate=$request.CreateSelfSigned([DateTimeOffset]::UtcNow.AddMinutes(-5),[DateTimeOffset]::UtcNow.AddHours(1))
 try { Expect-Fixture $certificate 'Chaîne du certificat non approuvée' } finally { $certificate.Dispose() }
} finally { $rsa.Dispose() }
try { Get-KermariaCodeSigningCertificate -CertificatePath $path | Out-Null; throw 'Missing certificate accepted' }
catch { if($_.Exception.GetType().FullName -cne 'System.Management.Automation.ItemNotFoundException'){throw} }
Write-Output 'PASS missing key, expired certificate, missing code-signing EKU, untrusted chain and absent certificate'
