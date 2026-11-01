# LAB_ONLY : contrôles statiques des commandes préparées, sans WDK ni VM.
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$runner = Join-Path $root 'run-staged-ewdk-lab.ps1'
$invoker = Join-Path $root 'invoke-staged-ewdk-lab.ps1'
$memoryInvoker = Join-Path $root 'invoke-ewdk-memory-lab.ps1'
$packager = Join-Path $root 'package\invoke-inf2cat-memory-lab.ps1'
foreach ($path in @($runner, $invoker, $memoryInvoker, $packager)) {
    $tokens = $null
    $errors = $null
    [System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$errors) | Out-Null
    if ($errors.Count -ne 0) { throw "Syntaxe PowerShell invalide : $path : $($errors[0])" }
}
$source = Get-Content -LiteralPath $runner -Raw -Encoding UTF8
$match = [regex]::Match($source, '(?s)\$batch\s*=\s*@''\r?\n(.*?)\r?\n''@')
if (-not $match.Success) { throw 'Batch EWDK introuvable dans le script invité.' }
$batch = $match.Groups[1].Value
if (-not $batch.Contains('call "__SETUP__" amd64') -or -not $batch.Contains('call "__SETUPVS__"')) {
    throw 'Initialisation EWDK x64 incomplète.'
}
foreach ($part in @('__SETUP__', '__SETUPVS__', '__MSBUILD__', '__INFVERIF__', '__PROJECT__', '__INF__', '__EVIDENCE__')) {
    if (-not $batch.Contains($part) -or -not $source.Contains("Replace('$part'")) { throw "Substitution manquante : $part" }
}
$buildLines = @($batch -split '\r?\n' | Where-Object { $_ -match '^"__MSBUILD__" "__PROJECT__" ' })
if ($buildLines.Count -ne 4) { throw 'Quatre builds WDK sont requis.' }
$expected = @(
    @{ Config = 'Debug'; Candidate = $false; Log = 'Debug' },
    @{ Config = 'Release'; Candidate = $false; Log = 'Release' },
    @{ Config = 'Debug'; Candidate = $true; Log = 'candidate-Debug' },
    @{ Config = 'Release'; Candidate = $true; Log = 'candidate-Release' }
)
for ($i = 0; $i -lt $expected.Count; $i++) {
    $line = $buildLines[$i]; $entry = $expected[$i]
    if ($line -notmatch ('/p:Configuration=' + $entry.Config + '(?:\s|$)') -or
        $line -notmatch '/p:Platform=x64(?:\s|$)' -or $line -notmatch '/p:SignMode=Off(?:\s|$)' -or
        $line -notmatch [regex]::Escape('__EVIDENCE__\' + $entry.Log + '.binlog') -or
        $line -notmatch [regex]::Escape('__EVIDENCE__\' + $entry.Log + '.log')) {
        throw "Commande WDK incohérente : $($entry.Log)"
    }
    if ([bool]($line -match '/p:KvpLabDataCandidate=true(?:\s|$)') -ne $entry.Candidate) {
        throw "Propriété candidate incohérente : $($entry.Log)"
    }
}
$lastBuildAt = $batch.LastIndexOf($buildLines[3], [StringComparison]::Ordinal)
if ($batch.IndexOf('/w /v', [StringComparison]::Ordinal) -le $lastBuildAt) { throw 'InfVerif doit suivre les quatre builds.' }
foreach ($step in @('setup_build', 'setup_vs', 'debug', 'release', 'candidate_debug', 'candidate_release', 'infverif')) {
    if (-not $batch.Contains("set `"${step}_rc=%ERRORLEVEL%`"")) { throw "Code de sortie non capturé : $step" }
}
if ($batch -match '(?i)echo\s+%ERRORLEVEL%') { throw 'Code de sortie relu après une autre commande.' }
if ($batch -match '(?i)pnputil|devcon|bcdedit|signtool|inf2cat|disable-(?:vm|netadapter)|set-vm') {
    throw 'Commande de chargement, signature ou modification de protection inattendue.'
}
if ($source -match '(?i)Get-FileHash[^\r\n]*ISO') { throw 'Empreinte ISO interdite.' }
$memorySource = Get-Content -LiteralPath $memoryInvoker -Raw -Encoding UTF8
if ($memorySource -notmatch 'archive\s+--format=zip\s+--output=\$archive\s+\$commit\s+windows/driver' -or
    $memorySource -match 'archive\s+--format=zip\s+--output=\$archive\s+HEAD\b' -or
    -not $memorySource.Contains("GetEntry('windows/driver/run-staged-ewdk-lab.ps1')")) {
    throw 'Lanceur en mémoire non lié à cette archive du commit sélectionné.'
}
if ($env:COMPUTERNAME -ieq 'RDC-07') {
    $probe = 'C:\LAB_ONLY\wdk-static-probe'
    if (Test-Path -LiteralPath $probe) { throw 'Chemin de sonde déjà présent.' }
    try {
        & $runner -EvidenceDirectory $probe -ArchivePath 'C:\LAB_ONLY\LAB_ONLY-source-test\source.zip' -ArchiveSha256 ('A' * 64) -SourceCommit ('a' * 40) | Out-Null
        throw 'Le garde-fou RDC-07 a accepté le poste.'
    } catch {
        if ($_.Exception.Message -notmatch 'execution interdite') { throw }
    }
    if (Test-Path -LiteralPath $probe) { throw 'Le garde-fou a créé un répertoire.' }
}
Write-Output 'LAB_ONLY : syntaxe, substitutions, ordre des commandes et refus RDC-07 verifies ; aucun WDK execute.'
