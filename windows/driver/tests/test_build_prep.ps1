# LAB_ONLY : contrôles statiques des commandes préparées, sans WDK ni VM.
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$runner = Join-Path $root 'run-staged-ewdk-lab.ps1'
$invoker = Join-Path $root 'invoke-staged-ewdk-lab.ps1'
foreach ($path in @($runner, $invoker)) {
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
$debugAt = $batch.IndexOf('/p:Configuration=Debug', [StringComparison]::Ordinal)
$releaseAt = $batch.IndexOf('/p:Configuration=Release', [StringComparison]::Ordinal)
$infAt = $batch.IndexOf('/w /v', [StringComparison]::Ordinal)
if ($debugAt -lt 0 -or $releaseAt -le $debugAt -or $infAt -le $releaseAt) { throw 'Ordre Debug, Release, InfVerif invalide.' }
if ([regex]::Matches($batch, '/p:SignMode=Off').Count -ne 2) { throw 'La signature automatique doit être désactivée dans les deux builds.' }
foreach ($step in @('setup_build', 'setup_vs', 'debug', 'release', 'infverif')) {
    if (-not $batch.Contains("set `"${step}_rc=%ERRORLEVEL%`"")) { throw "Code de sortie non capturé : $step" }
}
if ($batch -match '(?i)echo\s+%ERRORLEVEL%') { throw 'Code de sortie relu après une autre commande.' }
if ($batch -match '(?i)pnputil|devcon|bcdedit|signtool|inf2cat|disable-(?:vm|netadapter)|set-vm') {
    throw 'Commande de chargement, signature ou modification de protection inattendue.'
}
if ($source -match '(?i)Get-FileHash[^\r\n]*ISO') { throw 'Empreinte ISO interdite.' }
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
