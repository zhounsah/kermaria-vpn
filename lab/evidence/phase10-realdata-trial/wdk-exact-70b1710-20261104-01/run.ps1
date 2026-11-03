# LAB_ONLY. Exécuter depuis le profil local porteur du credential DPAPI.
$ErrorActionPreference = 'Stop'
$commit = '70b1710db041ce7cc23ac3cbcc5b97ef70d6fa1a'
$root = 'C:\LAB_ONLY\wdk-exact-70b1710-20261104-01'
$repo = (Resolve-Path (Join-Path $PSScriptRoot '../../../..')).Path
$zip = Join-Path $env:TEMP 'kvp-exact-70b1710-20261104-01.zip'
if (Test-Path $zip) { throw 'Archive temporaire déjà présente.' }
if ((git -C $repo rev-parse HEAD).Trim() -ne $commit) { throw 'HEAD différent du commit source figé.' }
git -C $repo archive --format=zip --output=$zip $commit windows/driver
if ($LASTEXITCODE -ne 0) { throw 'git archive a échoué.' }
$sha = (Get-FileHash $zip -Algorithm SHA256).Hash
$b64 = [Convert]::ToBase64String([IO.File]::ReadAllBytes($zip))
$cred = Import-Clixml -LiteralPath (Join-Path $env:LOCALAPPDATA 'KermariaVPN\KVPBuild.cred.xml')
$hostSession = New-PSSession -ComputerName 'KERMARIA-SRV-01' -ErrorAction Stop
try {
  $files = Invoke-Command -Session $hostSession -ArgumentList $cred,$root,$b64,$sha,$commit -ScriptBlock {
    param($credential,$root,$b64,$sha,$commit)
    $ErrorActionPreference='Stop'
    $v=Get-VM -Name 'KVP-WDK-BUILD-LAB' -ErrorAction Stop
    if ($v.Id -ne [guid]'e44d8b9f-0649-47e4-be63-065f9a761631' -or $v.State -ne 'Running') { throw 'VM inattendue ou arrêtée.' }
    $g=New-PSSession -VMId $v.Id -Credential $credential -ErrorAction Stop
    try {
      Invoke-Command -Session $g -ArgumentList $root,$b64,$sha,$commit -ScriptBlock {
        param($root,$b64,$sha,$commit)
        $ErrorActionPreference='Stop'
        if ($env:COMPUTERNAME -in @('RDC-07','SRV-01','KERMARIA-SRV-01')) { throw 'Invité de build attendu.' }
        if (Test-Path -LiteralPath $root) { throw 'Répertoire de campagne déjà présent.' }
        if (@(Get-Process msbuild,cl -ErrorAction SilentlyContinue).Count -ne 0) { throw 'Compilation concurrente détectée.' }
        New-Item -ItemType Directory -Path $root -ErrorAction Stop | Out-Null
        $archive=Join-Path $root 'source.zip'
        [IO.File]::WriteAllBytes($archive,[Convert]::FromBase64String($b64))
        if ((Get-FileHash $archive -Algorithm SHA256).Hash -ne $sha) { throw 'Archive corrompue.' }
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        [IO.Compression.ZipFile]::ExtractToDirectory($archive,(Join-Path $root 'source'))
        $zip=[IO.Compression.ZipFile]::OpenRead($archive); $count=0
        try {
          foreach($entry in $zip.Entries) {
            if($entry.FullName.EndsWith('/')) { continue }
            $stream=$entry.Open(); $h=[Security.Cryptography.SHA256]::Create()
            try { $expected=([BitConverter]::ToString($h.ComputeHash($stream))).Replace('-','') } finally { $stream.Dispose(); $h.Dispose() }
            if ((Get-FileHash -LiteralPath (Join-Path "$root\source" $entry.FullName) -Algorithm SHA256).Hash -ne $expected) { throw 'Source extraite différente.' }
            $count++
          }
        } finally { $zip.Dispose() }
        $batch=@"
@echo off
call "D:\BuildEnv\SetupBuildEnv.cmd" amd64 > "$root\setup-build.log" 2>&1
set "rc=%ERRORLEVEL%"
> "$root\setup-build.exitcode" echo %rc%
if not "%rc%"=="0" exit /b %rc%
call "D:\BuildEnv\SetupVSEnv.cmd" > "$root\setup-vs.log" 2>&1
set "rc=%ERRORLEVEL%"
> "$root\setup-vs.exitcode" echo %rc%
if not "%rc%"=="0" exit /b %rc%
"D:\Program Files\Microsoft Visual Studio\2022\BuildTools\MSBuild\Current\Bin\MSBuild.exe" "$root\source\windows\driver\KermariaVpnLab.vcxproj" /m:2 /nologo /p:Platform=x64 /p:SignMode=Off /p:KvpLabDataCandidate=true /p:KvpLabRealDataTrial=true /p:Configuration=Debug /bl:"$root\Debug.binlog" > "$root\Debug.log" 2>&1
set "rc=%ERRORLEVEL%"
> "$root\Debug.exitcode" echo %rc%
if not "%rc%"=="0" exit /b %rc%
"D:\Program Files\Microsoft Visual Studio\2022\BuildTools\MSBuild\Current\Bin\MSBuild.exe" "$root\source\windows\driver\KermariaVpnLab.vcxproj" /m:2 /nologo /p:Platform=x64 /p:SignMode=Off /p:KvpLabDataCandidate=true /p:KvpLabRealDataTrial=true /p:Configuration=Release /bl:"$root\Release.binlog" > "$root\Release.log" 2>&1
set "rc=%ERRORLEVEL%"
> "$root\Release.exitcode" echo %rc%
if not "%rc%"=="0" exit /b %rc%
exit /b 0
"@
        [IO.File]::WriteAllText("$root\build.cmd",$batch,[Text.Encoding]::ASCII)
        $start=(Get-Date).ToString('o'); $batchExit=$null; $errorText=$null
        try {
          $p=Start-Process -FilePath $env:ComSpec -ArgumentList @('/d','/c',"`"$root\build.cmd`"") -RedirectStandardOutput "$root\launcher.stdout.log" -RedirectStandardError "$root\launcher.stderr.log" -PassThru -ErrorAction Stop
          $p.WaitForExit()
          $batchExit=$p.ExitCode
        } catch { $errorText=$_.Exception.Message }
        $artifacts=@(Get-ChildItem "$root\source\windows\driver" -Recurse -File | Where-Object { $_.Extension -in '.sys','.inf','.cat' } | ForEach-Object { [pscustomobject]@{Path=$_.FullName;Name=$_.Name;Length=$_.Length;SHA256=(Get-FileHash $_.FullName -Algorithm SHA256).Hash;Signature=if($_.Extension -eq '.sys'){(Get-AuthenticodeSignature $_.FullName).Status.ToString()}else{$null}} })
        $codes=@{}; foreach($name in @('setup-build','setup-vs','Debug','Release')) { $f="$root\$name.exitcode"; $codes[$name]=if(Test-Path $f){(Get-Content -Raw $f).Trim()}else{$null} }
        [pscustomobject]@{SourceCommit=$commit;SourceArchiveSHA256=$sha;VerifiedSourceFiles=$count;Start=$start;End=(Get-Date).ToString('o');BatchExitCode=$batchExit;LaunchError=$errorText;NativeExitCodes=$codes;SignMode='Off';DriverInstallAttempted=$false;Artifacts=$artifacts} | ConvertTo-Json -Depth 8 | Set-Content -Encoding UTF8 "$root\manifest.json"
        Get-ChildItem -LiteralPath $root -File | Where-Object { $_.Name -ne 'source.zip' } | ForEach-Object { [pscustomobject]@{Name=$_.Name;Length=$_.Length;SHA256=(Get-FileHash $_.FullName -Algorithm SHA256).Hash;Data=[Convert]::ToBase64String([IO.File]::ReadAllBytes($_.FullName))} }
      } -ErrorAction Stop
    } finally { Remove-PSSession $g }
  } -ErrorAction Stop
  foreach($file in $files) {
    if($file.Name -notmatch '^[A-Za-z0-9._-]+$') { throw 'Nom de preuve inattendu.' }
    $dest=Join-Path $PSScriptRoot $file.Name
    if(Test-Path -LiteralPath $dest) { throw 'Preuve locale déjà présente.' }
    [IO.File]::WriteAllBytes($dest,[Convert]::FromBase64String($file.Data))
    if ((Get-Item $dest).Length -ne $file.Length -or (Get-FileHash $dest -Algorithm SHA256).Hash -ne $file.SHA256) { throw 'Transfert de preuve incorrect.' }
  }
} finally { Remove-PSSession $hostSession }
