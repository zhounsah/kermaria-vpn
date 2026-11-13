# LAB_ONLY. Build the exact committed driver sources in KVP-WDK-BUILD-LAB.
# This script neither signs nor installs a driver. Guest and local artifacts
# remain in new run directories; a failed step is retained for diagnosis.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidatePattern('^[a-z0-9][a-z0-9-]{1,40}$')][string]$RunId,
    [Parameter(Mandatory)][PSCredential]$GuestCredential
)
$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$specs = @(':(glob)windows/driver/*.c', ':(glob)windows/driver/*.h',
    ':(glob)windows/driver/*.inc', ':(glob)windows/driver/*.vcxproj',
    ':(glob)windows/driver/package/**')
if (@(git -C $repo status --porcelain --untracked-files=all -- windows/driver).Count) {
    throw 'Sources WDK non figées'
}
$sourceCommit = (git -C $repo log -1 --format=%H -- @specs).Trim()
if ($LASTEXITCODE -ne 0 -or $sourceCommit -notmatch '^[0-9a-f]{40}$') { throw 'Commit source invalide' }
$evidence = Join-Path $repo "lab\evidence\phase10-realdata-trial\wdk-$RunId"
$localArchive = Join-Path $env:TEMP "LAB_ONLY-source-$RunId.zip"
$guestArchive = "C:\LAB_ONLY\LAB_ONLY-source-$RunId.zip"
$guestRun = "C:\LAB_ONLY\wdk-$RunId"
$runner = Join-Path $repo 'scripts\WDK-DataTrial-Run-Capture-LAB.cmd'
if ((Test-Path -LiteralPath $evidence) -or (Test-Path -LiteralPath $localArchive)) {
    throw 'Run ID déjà présent : conserver les preuves et choisir un autre ID'
}
$hostSession = $null
try {
    git -C $repo archive --format=zip --output=$localArchive $sourceCommit windows/driver
    if ($LASTEXITCODE -ne 0) { throw 'git archive a échoué' }
    $archiveHash = (Get-FileHash -LiteralPath $localArchive -Algorithm SHA256).Hash
    $runnerHash = (Get-FileHash -LiteralPath $runner -Algorithm SHA256).Hash
    $archiveBytes = [IO.File]::ReadAllBytes($localArchive)
    $runnerBytes = [IO.File]::ReadAllBytes($runner)
    $hostSession = New-PSSession -ComputerName KERMARIA-SRV-01 -ErrorAction Stop
    $run = Invoke-Command -Session $hostSession -ArgumentList $GuestCredential,$guestArchive,$guestRun,$archiveBytes,$runnerBytes,$archiveHash,$runnerHash -ScriptBlock {
        param($credential,$archive,$root,$zipBytes,$cmdBytes,$zipHash,$cmdHash)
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
            Invoke-Command -Session $guest -ArgumentList $archive,$root,$zipBytes,$cmdBytes,$zipHash,$cmdHash -ScriptBlock {
                param($sourceZip,$buildRoot,$sourceBytes,$runnerBytes,$expectedZip,$expectedRunner)
                $ErrorActionPreference = 'Stop'
                if ($env:COMPUTERNAME -in @('RDC-07','SRV-01','KERMARIA-SRV-01')) { throw 'Invité WDK attendu' }
                if (-not $buildRoot.StartsWith('C:\LAB_ONLY\wdk-', [StringComparison]::OrdinalIgnoreCase) -or
                    (Test-Path -LiteralPath $buildRoot) -or (Test-Path -LiteralPath $sourceZip)) {
                    throw 'Chemin de campagne non neuf ou inattendu'
                }
                [IO.File]::WriteAllBytes($sourceZip,$sourceBytes)
                if ((Get-FileHash -LiteralPath $sourceZip -Algorithm SHA256).Hash -ine $expectedZip) {
                    throw 'Archive transférée altérée'
                }
                Add-Type -AssemblyName System.IO.Compression.FileSystem
                $zip = [IO.Compression.ZipFile]::OpenRead($sourceZip)
                try {
                    $entries = @($zip.Entries | Where-Object { $_.Name })
                    $src = Join-Path $buildRoot 'source'
                    $prefix = [IO.Path]::GetFullPath($src + '\')
                    foreach ($entry in $entries) {
                        $target = [IO.Path]::GetFullPath((Join-Path $src $entry.FullName.Replace('/','\')))
                        if (-not $target.StartsWith($prefix,[StringComparison]::OrdinalIgnoreCase)) {
                            throw 'Entrée ZIP hors répertoire source'
                        }
                    }
                    [IO.Directory]::CreateDirectory($src) | Out-Null
                    [IO.Compression.ZipFile]::ExtractToDirectory($sourceZip,$src)
                    $sha = [Security.Cryptography.SHA256]::Create()
                    try {
                        foreach ($entry in $entries) {
                            $stream = $entry.Open()
                            try { $expected = [BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-','') }
                            finally { $stream.Dispose() }
                            $path = Join-Path $src $entry.FullName.Replace('/','\')
                            if ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ine $expected) {
                                throw 'Fichier extrait altéré'
                            }
                        }
                    } finally { $sha.Dispose() }
                } finally { $zip.Dispose() }
                $cmd = Join-Path $buildRoot 'WDK-DataTrial-Run-Capture-LAB.cmd'
                [IO.File]::WriteAllBytes($cmd,$runnerBytes)
                if ((Get-FileHash -LiteralPath $cmd -Algorithm SHA256).Hash -ine $expectedRunner) {
                    throw 'Lanceur transféré altéré'
                }
                $codes = [ordered]@{}
                foreach ($config in @('Debug','Release')) {
                    $result = & $env:ComSpec /d /c $cmd $buildRoot $config 2>&1
                    $codes[$config] = $LASTEXITCODE
                    $result | Set-Content -LiteralPath (Join-Path $buildRoot "trial-$config.log") -Encoding UTF8
                    [IO.File]::WriteAllText((Join-Path $buildRoot "trial-$config.exitcode"),
                        [string]$codes[$config],[Text.Encoding]::ASCII)
                    if ($codes[$config] -ne 0) { break }
                }
                [pscustomobject]@{ ExitCode=if($codes.Contains('Release')){$codes['Release']}else{$codes['Debug']}; FilesVerified=$entries.Count;
                    SourceArchiveSHA256=$expectedZip; RunnerSHA256=$expectedRunner;
                    GuestRunPath=$buildRoot; Computer=$env:COMPUTERNAME;
                    DebugExitCode=$codes['Debug']; ReleaseExitCode=$codes['Release'] }
            } -ErrorAction Stop
        } finally { Remove-PSSession $guest }
    } -ErrorAction Stop
    New-Item -ItemType Directory -Path $evidence -ErrorAction Stop | Out-Null
    $run | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $evidence 'run.json') -Encoding UTF8
    $meta = [ordered]@{ RunId=$RunId; SourceCommit=$sourceCommit;
        SourceArchiveSHA256=$archiveHash; RunnerSHA256=$runnerHash;
        TrialDebugExitCode=$null; TrialReleaseExitCode=$null;
        Signing='Off'; DriverInstalled=$false; Artifacts=@() }
    $names = @('trial-Debug.log','trial-Debug.binlog','trial-Debug.exitcode',
        'trial-Release.log','trial-Release.binlog','trial-Release.exitcode')
    $artifacts = @(
        @('Debug','KermariaVpnLabDataTrial.sys'),@('Debug','KermariaVpnLabDataTrial.pdb'),
        @('Release','KermariaVpnLabDataTrial.sys'),@('Release','KermariaVpnLabDataTrial.pdb'))
    $inventory = Invoke-Command -Session $hostSession -ArgumentList $GuestCredential,$guestRun,$names,$artifacts -ScriptBlock {
        param($credential,$root,$files,$binarySpecs)
        $guest = New-PSSession -VMId ([guid]'e44d8b9f-0649-47e4-be63-065f9a761631') -Credential $credential -ErrorAction Stop
        try {
            Invoke-Command -Session $guest -ArgumentList $root,$files,$binarySpecs -ScriptBlock {
                param($path,$regular,$specs)
                $all = @()
                foreach ($name in $regular) { $all += [pscustomobject]@{ Name=$name; Path=(Join-Path $path $name); Configuration='' } }
                foreach ($spec in $specs) {
                    $all += [pscustomobject]@{ Name=$spec[1]; Configuration=$spec[0];
                        Path=(Join-Path $path ("source\windows\driver\LAB_ONLY_DATA_TRIAL\bin\x64\$($spec[0])\$($spec[1])")) }
                }
                foreach ($item in $all) {
                    if (Test-Path -LiteralPath $item.Path -PathType Leaf) {
                        $f = Get-Item -LiteralPath $item.Path
                        [pscustomobject]@{ Name=$item.Name; Configuration=$item.Configuration;
                            Path=$item.Path; Length=$f.Length;
                            SHA256=(Get-FileHash -LiteralPath $item.Path -Algorithm SHA256).Hash }
                    }
                }
            }
        } finally { Remove-PSSession $guest }
    } -ErrorAction Stop
    foreach ($file in $inventory) {
        $localName = if ($file.Configuration) { "$($file.Configuration)-$($file.Name)" } else { $file.Name }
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
        $target = if ($file.Configuration) {
            $artifactRoot = Join-Path $env:LOCALAPPDATA "KermariaVPN\BuildRuns\$RunId\artifacts\$($file.Configuration)"
            [IO.Directory]::CreateDirectory($artifactRoot) | Out-Null
            Join-Path $artifactRoot $file.Name
        } else { Join-Path $evidence $localName }
        if (Test-Path -LiteralPath $target) { throw "Preuve déjà présente : $localName" }
        $stream = [IO.File]::Create($target)
        try { foreach ($chunk in $chunks) {
            $bytes = [Convert]::FromBase64String([string]$chunk)
            $stream.Write($bytes,0,$bytes.Length)
        } } finally { $stream.Dispose() }
        if ((Get-Item -LiteralPath $target).Length -ne [long]$file.Length -or
            (Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash -ine $file.SHA256) {
            throw "Preuve altérée : $localName"
        }
    }
    $meta.TrialDebugExitCode = if (Test-Path (Join-Path $evidence 'trial-Debug.exitcode')) {
        (Get-Content (Join-Path $evidence 'trial-Debug.exitcode') -Raw).Trim() } else { $null }
    $meta.TrialReleaseExitCode = if (Test-Path (Join-Path $evidence 'trial-Release.exitcode')) {
        (Get-Content (Join-Path $evidence 'trial-Release.exitcode') -Raw).Trim() } else { $null }
    $meta.Artifacts = @($inventory | Where-Object { $_.Configuration } | ForEach-Object {
        [ordered]@{ Configuration=$_.Configuration; Name=$_.Name;
            Length=$_.Length; SHA256=$_.SHA256; Location='OutsideGit' } })
    $meta | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $evidence 'trial-manifest.json') -Encoding UTF8
    $inventory | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $evidence 'files-sha256.json') -Encoding UTF8
    if ($run.ExitCode -ne 0 -or $meta.TrialDebugExitCode -ne '0' -or
        $meta.TrialReleaseExitCode -ne '0' -or $meta.Artifacts.Count -ne 4) {
        throw "Build DATA_TRIAL incomplet ; code=$($run.ExitCode), preuve=$evidence"
    }
    [pscustomobject]@{ SourceCommit=$sourceCommit; RunId=$RunId; GuestExitCode=$run.ExitCode;
        FilesVerified=$run.FilesVerified; Artifacts=$meta.Artifacts; EvidencePath=$evidence }
} finally {
    if ($null -ne $hostSession) { Remove-PSSession $hostSession }
    if (Test-Path -LiteralPath $localArchive) { Remove-Item -LiteralPath $localArchive }
}
