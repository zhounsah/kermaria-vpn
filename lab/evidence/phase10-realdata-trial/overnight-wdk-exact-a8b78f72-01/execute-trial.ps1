$ErrorActionPreference = 'Stop'
$run = 'overnight-a8b78f72-01'
$commit = 'a8b78f72db5ad5a93e67cafb01dc9b3f0112bcc6'
$repo = (Resolve-Path (Join-Path $PSScriptRoot '../../../..')).Path
$reference = Join-Path $repo 'lab/evidence/phase10-realdata-trial/wdk-9d45ebf-01/trial-build.cmd'
$guestRoot = "C:\LAB_ONLY\wdk-$run"
$batch = (Get-Content -Raw -LiteralPath $reference).Replace('C:\LAB_ONLY\wdk-p10-trial-9d45ebf-01', $guestRoot)
if (($batch -split "`r?`n" | Where-Object { $_ -match 'MSBuild.exe' }).Count -ne 2) { throw 'Batch de référence inattendu.' }
$cred = Import-Clixml -LiteralPath (Join-Path $env:LOCALAPPDATA 'KermariaVPN\KVPBuild.cred.xml')
$session = New-PSSession -ComputerName 'KERMARIA-SRV-01' -ErrorAction Stop
try {
    $result = Invoke-Command -Session $session -ArgumentList $cred,$guestRoot,$batch,$commit,$run -ScriptBlock {
        param($c,$root,$batch,$commit,$run)
        $ErrorActionPreference='Stop'
        $v=Get-VM -Name 'KVP-WDK-BUILD-LAB'
        $s=Get-VMSwitch -Name 'vSwitch-KVP-WDK-LAB'
        $n=@(Get-VMNetworkAdapter -VMName $v.Name)
        if ($v.Id -ne [guid]'e44d8b9f-0649-47e4-be63-065f9a761631' -or $v.State -ne 'Running' -or $s.SwitchType -ne 'Private' -or $n.Count -ne 1 -or $n[0].SwitchName -ne $s.Name -or (Get-VMFirmware -VMName $v.Name).SecureBoot -ne 'On') { throw 'VM non conforme.' }
        $g=New-PSSession -VMId $v.Id -Credential $c -ErrorAction Stop
        try {
            Invoke-Command -Session $g -ArgumentList $root,$batch,$commit,$run -ScriptBlock {
                param($root,$batch,$commit,$run)
                $ErrorActionPreference='Stop'
                $summary=Get-Content -Raw (Join-Path $root 'summary.json') | ConvertFrom-Json
                $archive="C:\LAB_ONLY\LAB_ONLY-source-$run.zip"
                if ($summary.SourceCommit -ne $commit -or (Get-FileHash $archive -Algorithm SHA256).Hash -ne $summary.SourceArchiveSHA256) { throw 'Source archive incohérente.' }
                if (Test-Path (Join-Path $root 'trial-build.cmd')) { throw 'Run trial déjà présent.' }
                Add-Type -AssemblyName System.IO.Compression.FileSystem
                $zip=[IO.Compression.ZipFile]::OpenRead($archive)
                $count=0
                try {
                    foreach($entry in $zip.Entries) {
                        if ($entry.FullName.EndsWith('/')) { continue }
                        $path=Join-Path (Join-Path $root 'source') $entry.FullName
                        $sha=[Security.Cryptography.SHA256]::Create()
                        $stream=$entry.Open()
                        try { $expected=([BitConverter]::ToString($sha.ComputeHash($stream))).Replace('-','') } finally { $stream.Dispose(); $sha.Dispose() }
                        if (-not (Test-Path -LiteralPath $path) -or (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ne $expected) { throw "Source extraite différente: $($entry.FullName)" }
                        $count++
                    }
                } finally { $zip.Dispose() }
                $start=(Get-Date).ToString('o')
                [IO.File]::WriteAllText((Join-Path $root 'trial-build.cmd'),$batch,[Text.Encoding]::ASCII)
                & cmd.exe /d /c (Join-Path $root 'trial-build.cmd')
                $batchExit=$LASTEXITCODE
                $end=(Get-Date).ToString('o')
                $artifacts=@(Get-ChildItem (Join-Path $root 'source\windows\driver\LAB_ONLY_DATA_TRIAL') -Recurse -File -ErrorAction SilentlyContinue | Where-Object { $_.Extension -in '.sys','.pdb' } | ForEach-Object { [pscustomobject]@{Path=$_.FullName; SHA256=(Get-FileHash $_.FullName -Algorithm SHA256).Hash; Length=$_.Length; Signature=if($_.Extension -eq '.sys'){(Get-AuthenticodeSignature $_.FullName).Status.ToString()}else{$null}} })
                $manifest=[pscustomobject]@{SourceCommit=$commit; SourceArchiveSHA256=$summary.SourceArchiveSHA256; VerifiedArchiveEntries=$count; Start=$start; End=$end; BatchExitCode=$batchExit; Options='/p:Platform=x64 /p:SignMode=Off /p:KvpLabDataCandidate=true /p:KvpLabRealDataTrial=true /p:Configuration=Debug|Release'; Artifacts=$artifacts}
                $manifest | ConvertTo-Json -Depth 8 | Set-Content -Encoding UTF8 (Join-Path $root 'trial-manifest.json')
                Get-ChildItem $root -File | Where-Object { $_.Name -like 'trial-*' } | ForEach-Object { [pscustomobject]@{Name=$_.Name; SHA256=(Get-FileHash $_.FullName -Algorithm SHA256).Hash; Data=[Convert]::ToBase64String([IO.File]::ReadAllBytes($_.FullName))} }
            } -ErrorAction Stop
        } finally { Remove-PSSession $g }
    } -ErrorAction Stop
    foreach($file in $result) {
        if($file.Name -notmatch '^trial-[A-Za-z0-9._-]+$') { throw 'Nom inattendu.' }
        $path=Join-Path $PSScriptRoot $file.Name
        [IO.File]::WriteAllBytes($path,[Convert]::FromBase64String($file.Data))
        if((Get-FileHash $path -Algorithm SHA256).Hash -ne $file.SHA256) { throw 'Preuve altérée au transfert.' }
    }
} finally { Remove-PSSession $session }
