param(
  [Parameter(Mandatory)][string]$PackageDirectory,
  [Parameter(Mandatory)][string]$SignToolPath,
  [Parameter(Mandatory)][ValidatePattern('^[a-fA-F0-9]{40}$')][string]$ExpectedSignerThumbprint,
  [Parameter(Mandatory)][string]$OutputPath
)
$ErrorActionPreference='Stop'
$expected=@{
  'KermariaVpnLabDataTrial.inf'='1A9D9C37F60D5677C9468BF9AC6E0117EEF9E7FD25528BEA2FE23D05279EADE1'
  'KermariaVpnLabDataTrial.sys'='99BA3F191D22E902A649D56FBB47F3EB6626CA6337A6B91FEC60513BCC97E267'
}
$result=[ordered]@{Utc=[DateTime]::UtcNow.ToString('o');Computer=$env:COMPUTERNAME;Directory=$PackageDirectory;ExpectedSigner=$ExpectedSignerThumbprint.ToUpperInvariant();Status='NO_GO';Files=@();CatalogAuthenticode=$null;CatalogSigner=$null;Verifications=@();Error=$null}
try {
  if (-not (Test-Path -LiteralPath $SignToolPath -PathType Leaf)) { throw 'SignTool absent' }
  $cat=Join-Path $PackageDirectory 'kermariavpnlabdatatrial.cat'
  foreach ($name in @('KermariaVpnLabDataTrial.inf','KermariaVpnLabDataTrial.sys','kermariavpnlabdatatrial.cat')) {
    $path=Join-Path $PackageDirectory $name
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "missing file: $name" }
    $item=Get-Item -LiteralPath $path
    $hash=(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
    $result.Files+=@{Name=$name;Length=$item.Length;SHA256=$hash}
    if ($expected.ContainsKey($name) -and $hash -ne $expected[$name]) { throw "member hash mismatch: $name" }
  }
  $signature=Get-AuthenticodeSignature -LiteralPath $cat
  $result.CatalogAuthenticode=$signature.Status.ToString()
  $result.CatalogSigner=if ($signature.SignerCertificate) { $signature.SignerCertificate.Thumbprint } else { $null }
  if ($signature.Status -ne 'Valid' -or $result.CatalogSigner -ne $ExpectedSignerThumbprint) { throw 'catalog trust or signer mismatch' }
  foreach ($policy in @('/pa','/kp')) {
    foreach ($member in @('KermariaVpnLabDataTrial.inf','KermariaVpnLabDataTrial.sys')) {
      $log=@(& $SignToolPath verify /v $policy /c $cat (Join-Path $PackageDirectory $member) 2>&1 | ForEach-Object { $_.ToString() })
      $code=$LASTEXITCODE
      $result.Verifications+=@{Policy=$policy;Member=$member;ExitCode=$code;Output=$log}
      if ($code -ne 0) { throw "SignTool failed: $policy $member exit $code" }
    }
  }
  $result.Status='PASS_CATALOG_MEMBERS_ON_THIS_MACHINE'
} catch { $result.Error=$_.Exception.Message }
$result | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $OutputPath -Encoding UTF8
if ($result.Status -ne 'PASS_CATALOG_MEMBERS_ON_THIS_MACHINE') { exit 1 }
exit 0
