$ErrorActionPreference = 'Stop'
$expected = @{
  'KermariaVpnLabDataTrial.inf'='1A9D9C37F60D5677C9468BF9AC6E0117EEF9E7FD25528BEA2FE23D05279EADE1'
  'KermariaVpnLabDataTrial.sys'='99BA3F191D22E902A649D56FBB47F3EB6626CA6337A6B91FEC60513BCC97E267'
  'kermariavpnlabdatatrial.cat'='3A4183F203621952D90570D750C7A60082360ADB76933923A535835B701199A5'
}
$credential = Import-Clixml -LiteralPath (Join-Path $env:LOCALAPPDATA 'KermariaVPN\KVPBuild.cred.xml')
$vmId = [guid]'e44d8b9f-0649-47e4-be63-065f9a761631'
$result = Invoke-Command -ComputerName 'KERMARIA-SRV-01.home.bzh' -ArgumentList $vmId,$credential,$expected -ScriptBlock {
  param($vmId,$credential,$expected)
  $ErrorActionPreference='Stop'
  $vm=Get-VM -Id $vmId
  if ($vm.Name -ne 'KVP-WDK-BUILD-LAB' -or $vm.State -ne 'Running') { throw 'WDK identity or state mismatch' }
  Invoke-Command -VMId $vmId -Credential $credential -ArgumentList $expected -ScriptBlock {
    param($expected)
    $ErrorActionPreference='Stop'
    $dir='C:\LAB_ONLY\C2-25H2-package-20261104'
    $files=@(foreach ($name in ($expected.Keys | Sort-Object)) {
      $path=Join-Path $dir $name
      $hash=(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
      if ($hash -ne $expected[$name]) { throw "hash mismatch: $name" }
      [pscustomobject]@{Name=$name;SHA256=$hash;Length=(Get-Item -LiteralPath $path).Length;Authenticode=(Get-AuthenticodeSignature -LiteralPath $path).Status.ToString();Bytes=[Convert]::ToBase64String([IO.File]::ReadAllBytes($path))}
    })
    $tool='D:\Program Files\Windows Kits\10\bin\10.0.26100.0\x64\signtool.exe'
    $certs=@(foreach($store in @('Cert:\LocalMachine\My','Cert:\CurrentUser\My')) {
      Get-ChildItem $store | Where-Object { $_.Thumbprint -in @('F4C0F6BCC1AE24F496E4A53C6333A6FE3B3EC779','2703A88BAE3B08D14161EF48D818B35186D0630B') } | ForEach-Object { [pscustomobject]@{Store=$store;Thumbprint=$_.Thumbprint;Subject=$_.Subject;Issuer=$_.Issuer;NotBefore=$_.NotBefore;NotAfter=$_.NotAfter;HasPrivateKey=$_.HasPrivateKey;EnhancedKeyUsageList=$_.EnhancedKeyUsageList} }
    })
    [pscustomobject]@{Utc=[DateTime]::UtcNow.ToString('o');Computer=$env:COMPUTERNAME;Source=$dir;SignToolPresent=(Test-Path -LiteralPath $tool);SignTool=$tool;Certificates=$certs;Files=$files}
  }
}
if (@($result).Count -ne 1 -or @($result.Files).Count -ne 3) { throw 'unexpected result count' }
$target=Join-Path $PSScriptRoot 'unsigned-copy'
if (-not (Test-Path -LiteralPath $target)) { New-Item -ItemType Directory -Path $target | Out-Null }
$manifest=@(foreach ($f in $result.Files) {
  if (-not $expected.ContainsKey($f.Name)) { throw 'unexpected file' }
  $path=Join-Path $target $f.Name
  if (Test-Path -LiteralPath $path) {
    if ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ne $expected[$f.Name]) { throw 'existing copy mismatch' }
  } else { [IO.File]::WriteAllBytes($path,[Convert]::FromBase64String($f.Bytes)) }
  $hash=(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
  if ($hash -ne $expected[$f.Name]) { throw 'copy hash mismatch' }
  [pscustomobject]@{Name=$f.Name;Length=(Get-Item -LiteralPath $path).Length;SHA256=$hash;SourceAuthenticode=$f.Authenticode}
})
[pscustomobject]@{Utc=$result.Utc;WDKVMId=$vmId;Computer=$result.Computer;Source=$result.Source;IsolatedCopy=$target;SignToolPresent=$result.SignToolPresent;SignTool=$result.SignTool;Certificates=$result.Certificates;Files=$manifest;SigningAttempted=$false;InstallGate='NO_GO_UNSIGNED'} | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $PSScriptRoot 'wdk-candidate-readonly.json') -Encoding UTF8
Write-Output 'WDK_READ_AND_COPY_PASS; SIGNATURE_NOT_ATTEMPTED; INSTALL_NO_GO'
