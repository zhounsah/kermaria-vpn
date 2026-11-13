# LAB_ONLY: package a completed exact DATA_TRIAL WDK build in the build VM.
# Generates an unsigned catalog; never signs, installs or loads the driver.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidatePattern('^p10-[a-z0-9-]{1,40}$')][string]$BuildRunId,
    [Parameter(Mandatory)][ValidatePattern('^p10-[a-z0-9-]{1,40}$')][string]$PackageRunId,
    [Parameter(Mandatory)][PSCredential]$GuestCredential
)
$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$specs = @(':(glob)windows/driver/*.c', ':(glob)windows/driver/*.h',
    ':(glob)windows/driver/*.inc', ':(glob)windows/driver/*.vcxproj',
    ':(glob)windows/driver/package/**')
if (@(git -C $repo status --porcelain --untracked-files=all -- windows/driver).Count) {
    throw 'Sources pilote non figées'
}
$sourceCommit = (git -C $repo log -1 --format=%H -- @specs).Trim()
if ($LASTEXITCODE -ne 0 -or $sourceCommit -notmatch '^[0-9a-f]{40}$') { throw 'Commit pilote invalide' }
$buildEvidence = Join-Path $repo "lab\evidence\phase10-realdata-trial\wdk-$BuildRunId"
$manifest = Get-Content -LiteralPath (Join-Path $buildEvidence 'trial-manifest.json') -Raw | ConvertFrom-Json
if ($manifest.SourceCommit -ne $sourceCommit -or $manifest.TrialDebugExitCode -ne '0' -or
    $manifest.TrialReleaseExitCode -ne '0' -or $manifest.Signing -ne 'Off' -or
    $manifest.DriverInstalled -ne $false) { throw 'Build WDK actuel non qualifié' }
$sysRecord = @($manifest.Artifacts | Where-Object {
    $_.Configuration -eq 'Release' -and $_.Name -eq 'KermariaVpnLabDataTrial.sys' })
if ($sysRecord.Count -ne 1 -or $sysRecord[0].SHA256 -notmatch '^[A-Fa-f0-9]{64}$') {
    throw 'SYS Release absent du manifeste'
}
$sourceInf = Join-Path $repo 'windows\driver\package\KermariaVpnLabDataTrial.inx'
if (-not (Test-Path -LiteralPath $sourceInf -PathType Leaf)) { throw 'INF source absent' }
# Git archive contains the committed bytes, which can differ from the working
# tree on Windows because checkout converts LF to CRLF. Match the guest's
# extracted archive, never the checkout's presentation of the same file.
$infArchive = Join-Path $env:TEMP "LAB_ONLY-inf-$PackageRunId.zip"
if (Test-Path -LiteralPath $infArchive) { throw 'Archive INF temporaire déjà présente' }
try {
    git -C $repo archive --format=zip --output=$infArchive $sourceCommit windows/driver/package/KermariaVpnLabDataTrial.inx
    if ($LASTEXITCODE -ne 0) { throw 'Archive Git INF impossible' }
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip = [IO.Compression.ZipFile]::OpenRead($infArchive)
    try {
        $entry = $zip.GetEntry('windows/driver/package/KermariaVpnLabDataTrial.inx')
        if (-not $entry) { throw 'INF absent du commit pilote archive' }
        $stream = $entry.Open()
        $sha = [Security.Cryptography.SHA256]::Create()
        try { $infHash = [BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-','') }
        finally { $stream.Dispose(); $sha.Dispose() }
    } finally { $zip.Dispose() }
} finally { if (Test-Path -LiteralPath $infArchive) { Remove-Item -LiteralPath $infArchive } }
$evidence = Join-Path $repo "lab\evidence\phase10-realdata-trial\package-$PackageRunId"
$localPackage = Join-Path $env:LOCALAPPDATA "KermariaVPN\BuildRuns\$PackageRunId\package"
if ((Test-Path -LiteralPath $evidence) -or (Test-Path -LiteralPath $localPackage)) {
    throw 'PackageRunId déjà présent'
}
$hostSession = $null
try {
    $hostSession = New-PSSession -ComputerName KERMARIA-SRV-01 -ErrorAction Stop
    $result = Invoke-Command -Session $hostSession -ArgumentList $GuestCredential,$BuildRunId,$PackageRunId,$sourceCommit,$sysRecord[0].SHA256,$infHash -ScriptBlock {
        param($credential,$buildId,$packageId,$commit,$sysHash,$expectedInf)
        $ErrorActionPreference = 'Stop'
        $vm = Get-VM -Name KVP-WDK-BUILD-LAB -ErrorAction Stop
        $nic = @(Get-VMNetworkAdapter -VMName $vm.Name -ErrorAction Stop)
        $switch = Get-VMSwitch -Name vSwitch-KVP-WDK-LAB -ErrorAction Stop
        if ($vm.Id -ne [guid]'e44d8b9f-0649-47e4-be63-065f9a761631' -or
            $vm.State -ne 'Running' -or $nic.Count -ne 1 -or
            $nic[0].SwitchName -ne $switch.Name -or $switch.SwitchType -ne 'Private') {
            throw 'VM WDK ou isolation inattendue'
        }
        $guest = New-PSSession -VMId $vm.Id -Credential $credential -ErrorAction Stop
        try {
            Invoke-Command -Session $guest -ArgumentList $buildId,$packageId,$commit,$sysHash,$expectedInf -ScriptBlock {
                param($buildId,$packageId,$commit,$sysHash,$expectedInf)
                $ErrorActionPreference = 'Stop'
                if ($env:COMPUTERNAME -in @('RDC-07','SRV-01','KERMARIA-SRV-01')) {
                    throw 'Invité WDK attendu'
                }
                $build = "C:\LAB_ONLY\wdk-$buildId"
                $package = "C:\LAB_ONLY\package-$packageId"
                $srcInf = Join-Path $build 'source\windows\driver\package\KermariaVpnLabDataTrial.inx'
                $srcSys = Join-Path $build 'source\windows\driver\LAB_ONLY_DATA_TRIAL\bin\x64\Release\KermariaVpnLabDataTrial.sys'
                $infVerif = 'D:\Program Files\Windows Kits\10\Tools\10.0.26100.0\x64\InfVerif.exe'
                $inf2cat = 'D:\Program Files\Windows Kits\10\bin\10.0.26100.0\x86\Inf2Cat.exe'
                if (Test-Path -LiteralPath $package) { throw 'Dossier invité déjà présent' }
                foreach ($path in @($srcInf,$srcSys,$infVerif,$inf2cat)) {
                    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "Fichier absent : $path" }
                }
                if ((Get-FileHash -LiteralPath $srcInf -Algorithm SHA256).Hash -ine $expectedInf -or
                    (Get-FileHash -LiteralPath $srcSys -Algorithm SHA256).Hash -ine $sysHash) {
                    throw 'Source INF/SYS différente du commit/build vérifié'
                }
                [IO.Directory]::CreateDirectory($package) | Out-Null
                $inf = Join-Path $package 'KermariaVpnLabDataTrial.inf'
                $sys = Join-Path $package 'KermariaVpnLabDataTrial.sys'
                Copy-Item -LiteralPath $srcInf -Destination $inf
                Copy-Item -LiteralPath $srcSys -Destination $sys
                $check = & $infVerif /w /v $inf 2>&1
                $checkCode = $LASTEXITCODE
                $check | Set-Content -LiteralPath (Join-Path $package 'InfVerif-w.log') -Encoding UTF8
                if ($checkCode -ne 0) { throw "InfVerif échoué : $checkCode" }
                $nocat = & $inf2cat "/driver:$package" /os:10_GE_X64 /nocat 2>&1
                $nocatCode = $LASTEXITCODE
                $nocat | Set-Content -LiteralPath (Join-Path $package 'Inf2Cat-nocat.log') -Encoding UTF8
                if ($nocatCode -ne 0) { throw "Inf2Cat /nocat échoué : $nocatCode" }
                $catOutput = & $inf2cat "/driver:$package" /os:10_GE_X64 2>&1
                $catCode = $LASTEXITCODE
                $catOutput | Set-Content -LiteralPath (Join-Path $package 'Inf2Cat.log') -Encoding UTF8
                $cat = Join-Path $package 'kermariavpnlabdatatrial.cat'
                if ($catCode -ne 0 -or -not (Test-Path -LiteralPath $cat -PathType Leaf)) {
                    throw "Inf2Cat génération échouée : $catCode"
                }
                $files = @(Get-ChildItem -LiteralPath $package -File | ForEach-Object {
                    [pscustomobject]@{ Name=$_.Name; Path=$_.FullName; Length=$_.Length;
                        SHA256=(Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash;
                        Signature=if($_.Extension -in @('.sys','.cat')){
                            (Get-AuthenticodeSignature -LiteralPath $_.FullName).Status.ToString()
                        } else { '' } }
                })
                if (@($files | Where-Object { $_.Signature -and $_.Signature -ne 'NotSigned' }).Count) {
                    throw 'Signature inattendue dans le paquet'
                }
                [pscustomobject]@{ SourceCommit=$commit; BuildRunId=$buildId;
                    PackageRunId=$packageId; GuestPath=$package; GuestComputer=$env:COMPUTERNAME;
                    InfVerifExitCode=$checkCode; Inf2CatNoCatExitCode=$nocatCode;
                    Inf2CatExitCode=$catCode; Signing='Off'; DriverInstalled=$false;
                    Files=$files }
            }
        } finally { Remove-PSSession $guest }
    } -ErrorAction Stop
    [IO.Directory]::CreateDirectory($evidence) | Out-Null
    [IO.Directory]::CreateDirectory($localPackage) | Out-Null
    foreach ($file in $result.Files) {
        $destination = if ($file.Name -match '\.(inf|sys|cat)$') {
            Join-Path $localPackage $file.Name
        } else { Join-Path $evidence $file.Name }
        $chunks = Invoke-Command -Session $hostSession -ArgumentList $GuestCredential,$file.Path -ScriptBlock {
            param($credential,$path)
            $guest = New-PSSession -VMId ([guid]'e44d8b9f-0649-47e4-be63-065f9a761631') -Credential $credential -ErrorAction Stop
            try {
                Invoke-Command -Session $guest -ArgumentList $path -ScriptBlock {
                    param($target)
                    $data = [IO.File]::ReadAllBytes($target)
                    for ($i=0; $i -lt $data.Length; $i+=32768) {
                        [Convert]::ToBase64String($data,$i,[Math]::Min(32768,$data.Length-$i))
                    }
                }
            } finally { Remove-PSSession $guest }
        } -ErrorAction Stop
        $output = [IO.File]::Create($destination)
        try { foreach ($chunk in $chunks) {
            $bytes = [Convert]::FromBase64String([string]$chunk)
            $output.Write($bytes,0,$bytes.Length)
        } } finally { $output.Dispose() }
        if ((Get-Item -LiteralPath $destination).Length -ne [long]$file.Length -or
            (Get-FileHash -LiteralPath $destination -Algorithm SHA256).Hash -ine $file.SHA256) {
            throw "Transfert de paquet altéré : $($file.Name)"
        }
    }
    $result | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $evidence 'summary.json') -Encoding UTF8
    $result
} finally { if ($null -ne $hostSession) { Remove-PSSession $hostSession } }
