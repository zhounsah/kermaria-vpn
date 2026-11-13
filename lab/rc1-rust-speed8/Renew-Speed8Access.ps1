[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
$guest=Join-Path $PSScriptRoot '../speed8-qualification/Invoke-Speed8Guest.ps1'
$old=& $guest -Role Client -ScriptBlock { [IO.File]::ReadAllText('C:\ProgramData\KermariaVpnL3Active\speed8-authorization.json') }
$encoded=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes([string]$old))
$sign={
 $old=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('ENVELOPE_BASE64'))|ConvertFrom-Json
 $bytes=[Convert]::FromBase64String($old.Payload)
 $cert=@(Get-ChildItem Cert:\LocalMachine\My | Where-Object {$_.GetCertHashString('SHA256') -eq '0C8BACC480A5A45C9DBCF52F6335456BEB4947038C45BA7EC9900BCEDA99D37B'})
 if($cert.Count -ne 1){throw 'EXISTING_SERVER_IDENTITY_REQUIRED'}
 $ec=[Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPrivateKey($cert[0])
 try {
  if(!$ec.VerifyData($bytes,[Convert]::FromBase64String($old.Signature),[Security.Cryptography.HashAlgorithmName]::SHA256)){throw 'ORIGINAL_AUTHORIZATION_SIGNATURE_INVALID'}
  $claims=[Text.Encoding]::UTF8.GetString($bytes)|ConvertFrom-Json
  if($claims.Mode -ne 'LAB_ONLY' -or $claims.Organization -ne 'org-lab' -or $claims.Hub -ne 'speed8-l3' -or [guid]$claims.GuestSmbiosUuid -ne [guid]'ad8b4d49-9fc3-420a-885f-636d2980675c'){throw 'AUTHORIZATION_SCOPE_MISMATCH'}
  $now=[DateTimeOffset]::UtcNow
  $claims.NotBefore=$now.AddMinutes(-1).ToString('O');$claims.ExpiresAt=$now.AddMinutes(55).ToString('O')
  $bytes=[Text.Encoding]::UTF8.GetBytes(($claims|ConvertTo-Json -Compress))
  $sig=$ec.SignData($bytes,[Security.Cryptography.HashAlgorithmName]::SHA256)
  [pscustomobject]@{document=([ordered]@{Payload=[Convert]::ToBase64String($bytes);Signature=[Convert]::ToBase64String($sig)}|ConvertTo-Json -Compress);expires=$claims.ExpiresAt;profileSha256=$claims.ProfileHash;privateKeyExported=$false}
 }finally{$ec.Dispose()}
}
$signed=& $guest -Role Controller -ScriptBlock ([ScriptBlock]::Create($sign.ToString().Replace('ENVELOPE_BASE64',$encoded)))
$authorization=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes([string]$signed.document))
$install={
 $root='C:\LAB_ONLY\speed8-tunnel-20261112\rc1-client-20261113'
 if(!(Test-Path $root)){New-Item -ItemType Directory $root|Out-Null; & icacls.exe $root /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F'|Out-Null;if($LASTEXITCODE -ne 0){throw 'ACL_FAILED'}}
 $path='C:\ProgramData\KermariaVpnL3Active\speed8-authorization.json'
 $backup=Join-Path $root 'authorization.before.json'
 if(!(Test-Path -LiteralPath $backup)){Copy-Item -LiteralPath $path -Destination $backup}
 [IO.File]::WriteAllBytes($path,[Convert]::FromBase64String('AUTHORIZATION_BASE64'))
 [pscustomobject]@{sha256=(Get-FileHash $path).Hash;backupSha256=(Get-FileHash $backup).Hash;profileSha256=(Get-FileHash 'C:\ProgramData\KermariaVpnL3Active\profiles.json').Hash}
}
$result=& $guest -Role Client -ScriptBlock ([ScriptBlock]::Create($install.ToString().Replace('AUTHORIZATION_BASE64',$authorization)))
[pscustomobject]@{mode='LAB_ONLY';privateKeyExported=$false;expires=$signed.expires;profileHash=$signed.profileSha256;files=$result}
