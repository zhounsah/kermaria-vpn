# LAB_ONLY : build dans la VM de construction déjà démarrée. Le relais SRV-01
# ne crée aucun fichier ; sources et preuves transitent en mémoire PowerShell.
# Aucune signature, installation ou modification réseau n'est effectuée.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][PSCredential]$GuestCredential,
    [Parameter(Mandatory)][ValidatePattern('^[a-z0-9][a-z0-9-]{1,30}$')][string]$RunId
)
$ErrorActionPreference = 'Stop'
$vmId = [guid]'e44d8b9f-0649-47e4-be63-065f9a761631'
$vmName = 'KVP-WDK-BUILD-LAB'
$repo = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..\..')).Path
$evidence = Join-Path $repo "lab\evidence\phase10c-wdk\$RunId"
$archive = Join-Path ([System.IO.Path]::GetTempPath()) "kvp-wdk-$RunId.zip"
$guestArchive = "C:\LAB_ONLY\LAB_ONLY-source-$RunId.zip"
$guestEvidence = "C:\LAB_ONLY\wdk-$RunId"
if (Test-Path -LiteralPath $evidence) { throw 'Le dossier de preuve local existe déjà.' }
if (Test-Path -LiteralPath $archive) { throw 'Archive temporaire deja presente.' }
if (@(git -C $repo status --porcelain --untracked-files=all -- windows/driver).Count -ne 0) {
    throw 'Sources du pilote non figées : committer avant le build.'
}
$commit = (git -C $repo rev-parse --verify HEAD).Trim()
if ($LASTEXITCODE -ne 0 -or $commit -notmatch '^[0-9a-f]{40}$') { throw 'Commit source invalide.' }
$hostSession = $null
try {
    # Le commit sélectionné est immuable même si HEAD change pendant l'archive.
    git -C $repo archive --format=zip --output=$archive $commit windows/driver
    if ($LASTEXITCODE -ne 0) { throw 'Archive Git impossible.' }
    $archiveHash = (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash
    $archiveBase64 = [Convert]::ToBase64String([IO.File]::ReadAllBytes($archive))
    # Le lanceur exécuté dans l'invité doit provenir de cette même archive,
    # pas d'un fichier de travail susceptible de changer après le contrôle Git.
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip = [System.IO.Compression.ZipFile]::OpenRead($archive)
    try {
        $entry = $zip.GetEntry('windows/driver/run-staged-ewdk-lab.ps1')
        if ($null -eq $entry) { throw 'Lanceur invité absent de cette archive.' }
        $reader = [IO.StreamReader]::new($entry.Open(), [Text.Encoding]::UTF8, $true)
        try { $runner = $reader.ReadToEnd() } finally { $reader.Dispose() }
    } finally { $zip.Dispose() }
    $hostSession = New-PSSession -ComputerName 'KERMARIA-SRV-01' -ErrorAction Stop
    $result = Invoke-Command -Session $hostSession -ArgumentList $GuestCredential,$vmId,$vmName,$guestArchive,$guestEvidence,$archiveBase64,$archiveHash,$commit,$runner -ScriptBlock {
        param($credential,$expectedId,$expectedName,$sourcePath,$proofPath,$sourceBase64,$sourceHash,$sourceCommit,$runnerText)
        $ErrorActionPreference = 'Stop'
        $vm = Get-VM -Name $expectedName -ErrorAction Stop
        if ($vm.Id -ne $expectedId -or $vm.State -ne 'Running') { throw 'VM de construction absente, arrêtée ou remplacée.' }
        $switch = Get-VMSwitch -Name 'vSwitch-KVP-WDK-LAB' -ErrorAction Stop
        $nic = @(Get-VMNetworkAdapter -VMName $expectedName -ErrorAction Stop)
        if ($switch.SwitchType -ne 'Private' -or $nic.Count -ne 1 -or $nic[0].SwitchName -ne $switch.Name) {
            throw 'Isolation réseau de la VM inattendue.'
        }
        $firmware = Get-VMFirmware -VMName $expectedName -ErrorAction Stop
        if ($firmware.SecureBoot -ne 'On') { throw 'Secure Boot attendu sur la VM.' }
        $guest = $null
        try {
            $guest = New-PSSession -VMId $expectedId -Credential $credential -ErrorAction Stop
            Invoke-Command -Session $guest -ArgumentList $sourcePath,$proofPath,$sourceBase64,$sourceHash -ScriptBlock {
                param($path,$proof,$b64,$expectedHash)
                $ErrorActionPreference = 'Stop'
                if ($env:COMPUTERNAME -in @('RDC-07','SRV-01','KERMARIA-SRV-01')) { throw 'Invité de laboratoire attendu.' }
                if (-not (Test-Path -LiteralPath 'C:\LAB_ONLY')) { New-Item -ItemType Directory -Path 'C:\LAB_ONLY' | Out-Null }
                if ((Test-Path -LiteralPath $path) -or (Test-Path -LiteralPath $proof)) { throw 'Run ID déjà utilisé dans la VM.' }
                [IO.File]::WriteAllBytes($path, [Convert]::FromBase64String($b64))
                if ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ne $expectedHash) {
                    Remove-Item -LiteralPath $path
                    throw 'Archive transférée altérée.'
                }
            } -ErrorAction Stop | Out-Null
            $summary = Invoke-Command -Session $guest -ArgumentList $proofPath,$sourcePath,$sourceHash,$sourceCommit -ScriptBlock ([scriptblock]::Create($runnerText)) -ErrorAction Stop
            $files = Invoke-Command -Session $guest -ArgumentList $proofPath -ScriptBlock {
                param($root)
                Get-ChildItem -LiteralPath $root -File -ErrorAction Stop |
                    Where-Object { $_.Extension -in @('.log','.txt','.json','.exitcode','.inf','.binlog') } |
                    Select-Object -Property Name,Length
            } -ErrorAction Stop
            [pscustomobject]@{ Summary=$summary; Files=$files }
        } finally {
            if ($null -ne $guest) { Remove-PSSession $guest }
        }
    } -ErrorAction Stop
    # PSSession objects cannot cross the host remoting boundary. Reconnect to
    # the already running guest through the host, and stream bounded chunks.
    New-Item -ItemType Directory -Path $evidence -Force | Out-Null
    $fileNames = @($result.Files | Where-Object { $_.Length -le 20971520 } | Select-Object -ExpandProperty Name)
    foreach ($name in $fileNames) {
        if ($name -notmatch '^[A-Za-z0-9._-]+$') { throw "Nom de preuve inattendu : $name" }
        $chunks = Invoke-Command -Session $hostSession -ArgumentList $GuestCredential,$vmId,$guestEvidence,$name -ScriptBlock {
            param($credential,$id,$root,$fileName)
            $guest = New-PSSession -VMId $id -Credential $credential -ErrorAction Stop
            try {
                Invoke-Command -Session $guest -ArgumentList $root,$fileName -ScriptBlock {
                    param($dir,$leaf)
                    $data = [IO.File]::ReadAllBytes((Join-Path $dir $leaf))
                    for ($offset=0; $offset -lt $data.Length; $offset+=32768) {
                        $length = [Math]::Min(32768,$data.Length-$offset)
                        [Convert]::ToBase64String($data,$offset,$length)
                    }
                } -ErrorAction Stop
            } finally { Remove-PSSession $guest }
        } -ErrorAction Stop
        $target = Join-Path $evidence $name
        $output = [IO.File]::OpenWrite($target)
        try {
            foreach ($chunk in $chunks) {
                $bytes = [Convert]::FromBase64String([string]$chunk)
                $output.Write($bytes,0,$bytes.Length)
            }
        } finally { $output.Dispose() }
    }
    $result.Summary
} finally {
    if ($null -ne $hostSession) { Remove-PSSession $hostSession }
    if (Test-Path -LiteralPath $archive) { Remove-Item -LiteralPath $archive }
}
