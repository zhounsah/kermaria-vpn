# LAB_ONLY : build dans la VM de construction déjà démarrée. Le relais SRV-01
# ne crée aucun fichier ; sources et preuves transitent en mémoire PowerShell.
# Aucune signature, installation ou modification réseau n'est effectuée.
# Les preuves transférées sont hachées ; un résumé incomplet ou un build en
# échec provoque une erreur après conservation des fichiers disponibles.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][PSCredential]$GuestCredential,
    [Parameter(Mandatory)][ValidatePattern('^[a-z0-9][a-z0-9-]{1,30}$')][string]$RunId
)
$ErrorActionPreference = 'Stop'
function Assert-EwdkSummary($Summary, [string]$ExpectedCommit, [string]$ExpectedArchiveHash) {
    if ($null -eq $Summary -or $Summary.SourceCommit -ine $ExpectedCommit -or
        $Summary.SourceArchiveSHA256 -ine $ExpectedArchiveHash -or $Summary.SignMode -cne 'Off' -or
        $Summary.DriverInstallAttempted -ne $false) {
        throw 'Résumé WDK absent ou incohérent avec les sources et le mode attendu.'
    }
    foreach ($field in @('BatchExitCode','SetupBuildEnvExitCode','SetupVsExitCode','DebugExitCode',
                         'ReleaseExitCode','CandidateDebugExitCode','CandidateReleaseExitCode','InfVerifWExitCode')) {
        $property = $Summary.PSObject.Properties[$field]
        if ($null -eq $property -or $null -eq $property.Value -or [string]$property.Value -cne '0') {
            throw "Étape WDK absente ou échouée : $field"
        }
    }
    if ($Summary.InfUnchanged -ne $true -or $Summary.InfSHA256Before -notmatch '^[0-9A-Fa-f]{64}$' -or
        $Summary.InfSHA256After -ine $Summary.InfSHA256Before) {
        throw 'Stabilité de cet INF non démontrée.'
    }
    $patterns = @(
        '\\x64\\Debug\\KermariaVpnLabScaffold\.sys$',
        '\\x64\\Release\\KermariaVpnLabScaffold\.sys$',
        '\\LAB_ONLY_CANDIDATE\\bin\\x64\\Debug\\KermariaVpnLabDataCandidate\.sys$',
        '\\LAB_ONLY_CANDIDATE\\bin\\x64\\Release\\KermariaVpnLabDataCandidate\.sys$',
        '\\x64\\Debug\\KermariaVpnLabScaffold\.pdb$',
        '\\x64\\Release\\KermariaVpnLabScaffold\.pdb$',
        '\\LAB_ONLY_CANDIDATE\\bin\\x64\\Debug\\KermariaVpnLabDataCandidate\.pdb$',
        '\\LAB_ONLY_CANDIDATE\\bin\\x64\\Release\\KermariaVpnLabDataCandidate\.pdb$'
    )
    foreach ($pattern in $patterns) {
        $matches = @($Summary.Artifacts | Where-Object { $_.Path -match $pattern })
        if ($matches.Count -ne 1 -or $matches[0].SHA256 -notmatch '^[0-9A-Fa-f]{64}$' -or
            [long]$matches[0].Length -le 0) {
            throw 'SYS ou PDB WDK attendu absent, ambigu ou sans empreinte.'
        }
        if ($pattern -notmatch 'LAB_ONLY_CANDIDATE' -and $matches[0].Path -match '\\LAB_ONLY_CANDIDATE\\') {
            throw 'SYS ou PDB standard présent dans les sorties candidates.'
        }
    }
}
function Assert-EwdkEvidenceManifest($Files) {
    $required = @('summary.json','Debug.log','Release.log','candidate-Debug.log','candidate-Release.log',
                  'Debug.binlog','Release.binlog','candidate-Debug.binlog','candidate-Release.binlog',
                  'Debug.exitcode','Release.exitcode','candidate-Debug.exitcode','candidate-Release.exitcode',
                  'InfVerif-w.log','InfVerif-w.exitcode','KermariaVpnLab-candidate.inf')
    foreach ($name in $required) {
        $matches = @($Files | Where-Object { $_.Name -ieq $name })
        if ($matches.Count -ne 1 -or [long]$matches[0].Length -le 0) {
            throw "Preuve WDK obligatoire absente, vide ou ambiguë : $name"
        }
    }
    if (@($Files | Where-Object { [long]$_.Length -gt 20971520 }).Count -ne 0) {
        throw 'Une preuve WDK dépasse 20 Mio ; transfert partiel conservé mais non validé.'
    }
}
function Assert-CopiedEwdkEvidence([string]$Path, $File) {
    $copied = Get-Item -LiteralPath $Path -ErrorAction Stop
    if ($copied.PSIsContainer -or $copied.Length -ne [long]$File.Length -or
        (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash -ine $File.SHA256) {
        throw "Preuve tronquée ou modifiée au transfert : $($File.Name) ; dossier conservé pour diagnostic."
    }
}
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
                    ForEach-Object {
                        [pscustomobject]@{ Name=$_.Name; Length=$_.Length; SHA256=(Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash }
                    }
            } -ErrorAction Stop
            [pscustomobject]@{ Summary=$summary; Files=$files }
        } finally {
            if ($null -ne $guest) { Remove-PSSession $guest }
        }
    } -ErrorAction Stop
    # PSSession objects cannot cross the host remoting boundary. Reconnect to
    # the already running guest through the host, and stream bounded chunks.
    $files = @($result.Files)
    if ($files.Count -eq 0) { throw 'Aucune preuve WDK à transférer.' }
    New-Item -ItemType Directory -Path $evidence -ErrorAction Stop | Out-Null
    foreach ($file in $files) {
        $name = [string]$file.Name
        if ($name -notmatch '^[A-Za-z0-9._-]+$') { throw "Nom de preuve inattendu : $name" }
        if ($file.SHA256 -notmatch '^[0-9A-Fa-f]{64}$' -or [long]$file.Length -lt 0) {
            throw "Manifeste de preuve invalide : $name"
        }
        if ([long]$file.Length -gt 20971520) { continue }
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
        Assert-CopiedEwdkEvidence -Path $target -File $file
    }
    Assert-EwdkEvidenceManifest -Files $files
    # Le résultat affiché est exactement le résumé transféré et vérifié,
    # plutôt qu'un second objet qui pourrait diverger du fichier archivé.
    $savedSummary = Get-Content -LiteralPath (Join-Path $evidence 'summary.json') -Raw | ConvertFrom-Json
    Assert-EwdkSummary -Summary $savedSummary -ExpectedCommit $commit -ExpectedArchiveHash $archiveHash
    $savedSummary
} finally {
    if ($null -ne $hostSession) { Remove-PSSession $hostSession }
    if (Test-Path -LiteralPath $archive) { Remove-Item -LiteralPath $archive }
}
