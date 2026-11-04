# Lecture seule : vérification du catalogue non signé et des fichiers exacts.
$ErrorActionPreference='Stop'
$cred=Import-Clixml -LiteralPath (Join-Path $env:LOCALAPPDATA 'KermariaVPN/KVPBuild.cred.xml')
$h=New-PSSession -ComputerName 'KERMARIA-SRV-01' -ErrorAction Stop
try {
 $result=Invoke-Command -Session $h -ArgumentList $cred -ScriptBlock {
  param($c)
  $v=Get-VM -Name 'KVP-WDK-BUILD-LAB' -ErrorAction Stop
  if($v.Id -ne [guid]'e44d8b9f-0649-47e4-be63-065f9a761631' -or $v.State -ne 'Running'){throw 'VM inattendue.'}
  $g=New-PSSession -VMId $v.Id -Credential $c -ErrorAction Stop
  try {Invoke-Command -Session $g -ScriptBlock {
   $p='C:\LAB_ONLY\reprise-package-20261104'; $cat=Join-Path $p 'kermariavpnlabdatatrial.cat'; $inf=Join-Path $p 'KermariaVpnLabDataTrial.inf'; $sys=Join-Path $p 'KermariaVpnLabDataTrial.sys'
   $sign='D:\Program Files\Windows Kits\10\bin\10.0.26100.0\x64\signtool.exe'
   $catOut=(& $sign verify /v /kp $cat 2>&1 | Out-String); $catCode=$LASTEXITCODE
   $infOut=(& $sign verify /v /kp /c $cat $inf 2>&1 | Out-String); $infCode=$LASTEXITCODE
   $sysOut=(& $sign verify /v /kp /c $cat $sys 2>&1 | Out-String); $sysCode=$LASTEXITCODE
   $dump=(& certutil.exe -dump $cat 2>&1 | Out-String); $dumpCode=$LASTEXITCODE
   [pscustomobject]@{TimeUtc=[DateTime]::UtcNow.ToString('o');CatHash=(Get-FileHash $cat -Algorithm SHA256).Hash;InfHash=(Get-FileHash $inf -Algorithm SHA256).Hash;SysHash=(Get-FileHash $sys -Algorithm SHA256).Hash;CatalogVerifyExit=$catCode;CatalogVerifyOutput=$catOut;InfVerifyExit=$infCode;InfVerifyOutput=$infOut;SysVerifyExit=$sysCode;SysVerifyOutput=$sysOut;CertutilDumpExit=$dumpCode;CertutilDump=$dump}
  } -ErrorAction Stop} finally {Remove-PSSession $g}
 } -ErrorAction Stop
 $result | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $PSScriptRoot 'catalog-verification.json') -Encoding UTF8
} finally {Remove-PSSession $h}
