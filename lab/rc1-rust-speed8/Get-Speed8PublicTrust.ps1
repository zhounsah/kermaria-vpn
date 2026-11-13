[CmdletBinding()]
param([string]$OutputDirectory = (Join-Path $PSScriptRoot '../../.codex/private-rc1'))
$ErrorActionPreference='Stop'
$root=[IO.Path]::GetFullPath($OutputDirectory)
if(!(Test-Path -LiteralPath $root) -or !(Get-Acl $root).AreAccessRulesProtected){throw 'PRIVATE_DIRECTORY_REQUIRED'}
$guest=Join-Path $PSScriptRoot '../speed8-qualification/Invoke-Speed8Guest.ps1'
foreach($role in @('Controller','Client')) {
 $result=& $guest -Role $role -ScriptBlock {
  $certs=@(Get-ChildItem Cert:\LocalMachine\My | Where-Object {$_.Subject -like 'CN=KVP-*lab.home.bzh'})
  if($certs.Count -ne 1 -or !$certs[0].HasPrivateKey){throw 'EXPECTED_LAB_IDENTITY_REQUIRED'}
  $rootCert=@(Get-ChildItem Cert:\LocalMachine\Root | Where-Object {$_.GetCertHashString('SHA256') -eq 'FEB7EFCD197400543841FCAD35AECD4E115BC6EBCD2D0098531713A2ECA74319'})
  if($rootCert.Count -ne 1){throw 'PINNED_EXISTING_ROOT_REQUIRED'}
  $cert=$certs[0]
  $key=[Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPrivateKey($cert)
  try { [pscustomobject]@{certificate=[Convert]::ToBase64String($cert.RawData);ca=[Convert]::ToBase64String($rootCert[0].RawData);sha256=$cert.GetCertHashString('SHA256');exportPolicy=$key.Key.ExportPolicy.ToString();baseCrl=[Convert]::ToBase64String([IO.File]::ReadAllBytes('C:\LAB_ONLY\kvp-mtls-20261111\incoming\current-base.crl'));deltaCrl=[Convert]::ToBase64String([IO.File]::ReadAllBytes('C:\LAB_ONLY\kvp-mtls-20261111\incoming\current-delta.crl'))} }finally{$key.Dispose()}
 }
 [IO.File]::WriteAllBytes((Join-Path $root "$role.der"),[Convert]::FromBase64String($result.certificate))
 [IO.File]::WriteAllBytes((Join-Path $root 'ca.der'),[Convert]::FromBase64String($result.ca))
 [IO.File]::WriteAllBytes((Join-Path $root "$role-base.crl"),[Convert]::FromBase64String($result.baseCrl))
 [IO.File]::WriteAllBytes((Join-Path $root "$role-delta.crl"),[Convert]::FromBase64String($result.deltaCrl))
 [pscustomobject]@{role=$role;certificateSha256=$result.sha256;privateKeyExported=$false;exportPolicy=$result.exportPolicy}
}
