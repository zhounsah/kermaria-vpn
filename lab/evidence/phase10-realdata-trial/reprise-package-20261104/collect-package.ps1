# LAB_ONLY : assemblage sans signature ni installation, sur SYS Release existant.
$ErrorActionPreference='Stop'
$repo=(Resolve-Path (Join-Path $PSScriptRoot '../../../..')).Path
$inx=Join-Path $repo 'windows/driver/package/KermariaVpnLabDataTrial.inx'
$inxHash=(Get-FileHash -LiteralPath $inx -Algorithm SHA256).Hash
$sysHash='99BA3F191D22E902A649D56FBB47F3EB6626CA6337A6B91FEC60513BCC97E267'
$cred=Import-Clixml -LiteralPath (Join-Path $env:LOCALAPPDATA 'KermariaVPN/KVPBuild.cred.xml')
$hostSession=New-PSSession -ComputerName 'KERMARIA-SRV-01' -ErrorAction Stop
try {
 $result=Invoke-Command -Session $hostSession -ArgumentList $cred,$inxHash,$sysHash -ScriptBlock {
  param($credential,$expectedInf,$expectedSys)
  $ErrorActionPreference='Stop'
  $v=Get-VM -Name 'KVP-WDK-BUILD-LAB' -ErrorAction Stop
  if($v.Id -ne [guid]'e44d8b9f-0649-47e4-be63-065f9a761631' -or $v.State -ne 'Running'){throw 'VM WDK inattendue.'}
  $g=New-PSSession -VMId $v.Id -Credential $credential -ErrorAction Stop
  try { Invoke-Command -Session $g -ArgumentList $expectedInf,$expectedSys -ScriptBlock {
   param($expectedInf,$expectedSys)
   $ErrorActionPreference='Stop'
   $build='C:\LAB_ONLY\wdk-exact-70b1710-20261104-01'
   $package='C:\LAB_ONLY\reprise-package-20261104'
   $srcInf=Join-Path $build 'source\windows\driver\package\KermariaVpnLabDataTrial.inx'
   $srcSys=Join-Path $build 'source\windows\driver\LAB_ONLY_DATA_TRIAL\bin\x64\Release\KermariaVpnLabDataTrial.sys'
   $infVerif='D:\Program Files\Windows Kits\10\Tools\10.0.26100.0\x64\InfVerif.exe'
   $inf2cat='D:\Program Files\Windows Kits\10\bin\10.0.26100.0\x86\Inf2Cat.exe'
   $dumpbin='D:\Program Files\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC\14.44.35207\bin\Hostx64\x64\dumpbin.exe'
   if(Test-Path $package){throw 'Dossier de campagne déjà présent.'}
   if((Get-FileHash $srcInf -Algorithm SHA256).Hash -ne $expectedInf -or (Get-FileHash $srcSys -Algorithm SHA256).Hash -ne $expectedSys){throw 'Source ou SYS différent des empreintes attendues.'}
   foreach($tool in @($infVerif,$inf2cat,$dumpbin)){if(!(Test-Path $tool)){throw "Outil absent : $tool"}}
   New-Item -ItemType Directory -Path $package | Out-Null
   $inf=Join-Path $package 'KermariaVpnLabDataTrial.inf'; $sys=Join-Path $package 'KermariaVpnLabDataTrial.sys'
   Copy-Item -LiteralPath $srcInf -Destination $inf; Copy-Item -LiteralPath $srcSys -Destination $sys
   if((Get-FileHash $inf -Algorithm SHA256).Hash -ne $expectedInf -or (Get-FileHash $sys -Algorithm SHA256).Hash -ne $expectedSys){throw 'Copie divergente.'}
   & $infVerif /w /v $inf *> (Join-Path $package 'infverif.log'); $infCode=$LASTEXITCODE
   & $inf2cat "/driver:$package" '/os:10_GE_X64,Server2025_X64' /nocat *> (Join-Path $package 'inf2cat-nocat.log'); $noCatCode=$LASTEXITCODE
   $catCode=$null
   if($infCode -eq 0 -and $noCatCode -eq 0){ & $inf2cat "/driver:$package" '/os:10_GE_X64,Server2025_X64' *> (Join-Path $package 'inf2cat.log'); $catCode=$LASTEXITCODE }
   & $dumpbin /headers $sys *> (Join-Path $package 'dumpbin-headers.log'); $dumpCode=$LASTEXITCODE
   $files=@(Get-ChildItem $package -File | ForEach-Object { [pscustomobject]@{Name=$_.Name;Length=$_.Length;SHA256=(Get-FileHash $_.FullName -Algorithm SHA256).Hash;Signature=if($_.Extension -in '.sys','.cat'){(Get-AuthenticodeSignature $_.FullName).Status.ToString()}else{$null}} })
   $logs=@{}; foreach($n in @('infverif.log','inf2cat-nocat.log','inf2cat.log','dumpbin-headers.log')){ $p=Join-Path $package $n; if(Test-Path $p){$logs[$n]=Get-Content -Raw -LiteralPath $p} }
   [pscustomobject]@{TimeUtc=[DateTime]::UtcNow.ToString('o');Guest=$env:COMPUTERNAME;GuestPath=$package;BuildPath=$build;SourceCommit='70b1710db041ce7cc23ac3cbcc5b97ef70d6fa1a';TargetOS='10_GE_X64,Server2025_X64';InfSourceSHA256=$expectedInf;ReleaseSysSHA256=$expectedSys;InfVerifExitCode=$infCode;Inf2CatNoCatExitCode=$noCatCode;Inf2CatExitCode=$catCode;DumpbinExitCode=$dumpCode;Tools=@($infVerif,$inf2cat,$dumpbin);Files=$files;Logs=$logs;Signing='Off';DriverInstallAttempted=$false}
  } -ErrorAction Stop } finally {Remove-PSSession $g}
 } -ErrorAction Stop
 $result | ConvertTo-Json -Depth 9 | Set-Content -LiteralPath (Join-Path $PSScriptRoot 'result.json') -Encoding UTF8
} finally {Remove-PSSession $hostSession}
