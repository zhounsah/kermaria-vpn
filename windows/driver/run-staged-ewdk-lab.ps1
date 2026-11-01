# LAB_ONLY. À transmettre par Invoke-Command -FilePath à une session PowerShell Direct
# déjà authentifiée sur KVP-WDK-BUILD-LAB. Ne signe ni n'installe de pilote.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidatePattern('^C:\\LAB_ONLY\\[A-Za-z0-9_-]+$')]
    [string]$EvidenceDirectory,
    [Parameter(Mandatory)][string]$ArchivePath,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-fA-F]{64}$')][string]$ArchiveSha256,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-fA-F]{40}$')][string]$SourceCommit
)

$ErrorActionPreference = 'Stop'
if ($env:COMPUTERNAME -in @('RDC-07', 'SRV-01', 'KERMARIA-SRV-01')) {
    throw 'LAB_ONLY : execution interdite sur le poste ou sur SRV-01.'
}
$resolvedEvidence = [System.IO.Path]::GetFullPath($EvidenceDirectory).TrimEnd('\')
if (-not $resolvedEvidence.StartsWith('C:\LAB_ONLY\', [StringComparison]::OrdinalIgnoreCase) -or
    $resolvedEvidence -ne $EvidenceDirectory.TrimEnd('\')) {
    throw 'Le répertoire de preuve doit être un nouveau sous-dossier direct de C:\LAB_ONLY.'
}
$resolvedArchive = [System.IO.Path]::GetFullPath($ArchivePath)
if (-not $resolvedArchive.StartsWith('C:\LAB_ONLY\LAB_ONLY-source-', [StringComparison]::OrdinalIgnoreCase) -or
    $resolvedArchive -ne $ArchivePath -or
    [System.IO.Path]::GetExtension($ArchivePath) -ne '.zip') {
    throw 'Archive source hors du dossier de transfert LAB_ONLY.'
}

# Archive de sources déjà copiée ; aucune empreinte ISO.
$archiveHash = $ArchiveSha256.ToUpperInvariant()
$archive = $ArchivePath
$ewdkRoot = 'D:\'
$launch = Join-Path $ewdkRoot 'LaunchBuildEnv.cmd'
$setup = Join-Path $ewdkRoot 'BuildEnv\SetupBuildEnv.cmd'
$setupVs = Join-Path $ewdkRoot 'BuildEnv\SetupVSEnv.cmd'
$msbuild = Join-Path $ewdkRoot 'Program Files\Microsoft Visual Studio\2022\BuildTools\MSBuild\Current\Bin\MSBuild.exe'
$infverif = Join-Path $ewdkRoot 'Program Files\Windows Kits\10\Tools\10.0.26100.0\x64\InfVerif.exe'

if (Test-Path -LiteralPath $EvidenceDirectory) { throw 'Répertoire de preuve déjà présent : choisir un nouveau nom.' }
if (-not (Test-Path -LiteralPath $archive -PathType Leaf)) { throw 'Archive pilote absente de la VM.' }
if (-not (Test-Path -LiteralPath $launch -PathType Leaf)) { throw 'LaunchBuildEnv.cmd absent du DVD EWDK D:.' }
foreach ($tool in @($setup, $setupVs, $msbuild, $infverif)) {
    if (-not (Test-Path -LiteralPath $tool -PathType Leaf)) { throw "Outil EWDK attendu absent : $tool" }
}
$actualHash = (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash
if ($actualHash -ne $archiveHash) { throw "Archive pilote différente du manifeste : $actualHash" }

New-Item -ItemType Directory -Path $EvidenceDirectory -ErrorAction Stop | Out-Null
$source = Join-Path $EvidenceDirectory 'source'
Expand-Archive -LiteralPath $archive -DestinationPath $source -ErrorAction Stop
$driver = Join-Path $source 'windows\driver'
$project = Join-Path $driver 'KermariaVpnLab.vcxproj'
$inx = Join-Path $driver 'package\KermariaVpnLab.inx'
if (-not (Test-Path -LiteralPath $project -PathType Leaf) -or -not (Test-Path -LiteralPath $inx -PathType Leaf)) {
    throw 'Archive extraite sans projet WDK ou candidat INX attendu.'
}
$inf = Join-Path $EvidenceDirectory 'KermariaVpnLab-candidate.inf'
Copy-Item -LiteralPath $inx -Destination $inf -ErrorAction Stop
$infHashBefore = (Get-FileHash -LiteralPath $inf -Algorithm SHA256).Hash

# LaunchBuildEnv.cmd lance lui-même un nouveau cmd /k. Pour conserver les
# variables dans le batch non interactif, appeler son SetupBuildEnv.cmd interne.
# L'environnement EWDK est établi puis consommé dans le même cmd.exe.
# Le batch continue après un échec Debug pour conserver aussi le diagnostic Release et InfVerif.
$batch = @'
@echo off
setlocal
cd /d "__EWDK__"
call "__SETUP__" amd64 > "__EVIDENCE__\setup-build-env.log" 2>&1
set "setup_build_rc=%ERRORLEVEL%"
echo %setup_build_rc% > "__EVIDENCE__\setup-build-env.exitcode"
if not "%setup_build_rc%"=="0" exit /b 11
call "__SETUPVS__" > "__EVIDENCE__\setup-vs.log" 2>&1
set "setup_vs_rc=%ERRORLEVEL%"
echo %setup_vs_rc% > "__EVIDENCE__\setup-vs.exitcode"
if not "%setup_vs_rc%"=="0" exit /b 12
where cl > "__EVIDENCE__\where-cl.txt" 2>&1
echo __MSBUILD__> "__EVIDENCE__\msbuild-path.txt"
echo __INFVERIF__> "__EVIDENCE__\infverif-path.txt"
cl /Bv > "__EVIDENCE__\cl-version.txt" 2>&1
"__MSBUILD__" -version -nologo > "__EVIDENCE__\msbuild-version.txt" 2>&1
echo WindowsSdkDir=%WindowsSdkDir% > "__EVIDENCE__\ewdk-environment.txt"
echo VCToolsVersion=%VCToolsVersion% >> "__EVIDENCE__\ewdk-environment.txt"
"__MSBUILD__" "__PROJECT__" /m:2 /nologo /p:Configuration=Debug /p:Platform=x64 /p:WindowsTargetPlatformVersion=10.0.26100.0 /p:SignMode=Off /bl:"__EVIDENCE__\Debug.binlog" > "__EVIDENCE__\Debug.log" 2>&1
set "debug_rc=%ERRORLEVEL%"
echo %debug_rc% > "__EVIDENCE__\Debug.exitcode"
"__MSBUILD__" "__PROJECT__" /m:2 /nologo /p:Configuration=Release /p:Platform=x64 /p:WindowsTargetPlatformVersion=10.0.26100.0 /p:SignMode=Off /bl:"__EVIDENCE__\Release.binlog" > "__EVIDENCE__\Release.log" 2>&1
set "release_rc=%ERRORLEVEL%"
echo %release_rc% > "__EVIDENCE__\Release.exitcode"
"__MSBUILD__" "__PROJECT__" /m:2 /nologo /p:Configuration=Debug /p:Platform=x64 /p:WindowsTargetPlatformVersion=10.0.26100.0 /p:SignMode=Off /p:KvpLabDataCandidate=true /bl:"__EVIDENCE__\candidate-Debug.binlog" > "__EVIDENCE__\candidate-Debug.log" 2>&1
set "candidate_debug_rc=%ERRORLEVEL%"
echo %candidate_debug_rc% > "__EVIDENCE__\candidate-Debug.exitcode"
"__MSBUILD__" "__PROJECT__" /m:2 /nologo /p:Configuration=Release /p:Platform=x64 /p:WindowsTargetPlatformVersion=10.0.26100.0 /p:SignMode=Off /p:KvpLabDataCandidate=true /bl:"__EVIDENCE__\candidate-Release.binlog" > "__EVIDENCE__\candidate-Release.log" 2>&1
set "candidate_release_rc=%ERRORLEVEL%"
echo %candidate_release_rc% > "__EVIDENCE__\candidate-Release.exitcode"
"__INFVERIF__" /w /v "__INF__" > "__EVIDENCE__\InfVerif-w.log" 2>&1
set "infverif_rc=%ERRORLEVEL%"
echo %infverif_rc% > "__EVIDENCE__\InfVerif-w.exitcode"
exit /b 0
'@
$batch = $batch.Replace('__EWDK__', $ewdkRoot).Replace('__SETUP__', $setup).Replace('__SETUPVS__', $setupVs).
    Replace('__MSBUILD__', $msbuild).Replace('__INFVERIF__', $infverif).
    Replace('__EVIDENCE__', $EvidenceDirectory).Replace('__PROJECT__', $project).Replace('__INF__', $inf)
$batchPath = Join-Path $EvidenceDirectory 'run-ewdk.cmd'
[System.IO.File]::WriteAllText($batchPath, $batch, [System.Text.Encoding]::ASCII)
& $env:ComSpec /d /c $batchPath *> (Join-Path $EvidenceDirectory 'batch-console.log')
$batchExit = $LASTEXITCODE
$infHashAfter = (Get-FileHash -LiteralPath $inf -Algorithm SHA256).Hash

function Read-ExitCode([string]$name) {
    $path = Join-Path $EvidenceDirectory "$name.exitcode"
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { return $null }
    $value = (Get-Content -LiteralPath $path -Raw).Trim()
    if ($value -notmatch '^[0-9]+$') { return $null }
    return [int]$value
}

$artifacts = @(Get-ChildItem -LiteralPath $driver -Recurse -File -ErrorAction Stop |
    Where-Object { $_.Extension -in @('.sys', '.pdb', '.inf', '.cat') } |
    ForEach-Object {
        [pscustomobject]@{
            Path = $_.FullName
            Length = $_.Length
            SHA256 = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash
        }
    })
$summary = [pscustomobject]@{
    Mode = 'LAB_ONLY'
    SourceCommit = $SourceCommit
    SourceArchiveSHA256 = $actualHash
    ComputerName = $env:COMPUTERNAME
    OSVersion = [Environment]::OSVersion.VersionString
    EvidenceDirectory = $EvidenceDirectory
    BatchExitCode = $batchExit
    SetupBuildEnvExitCode = Read-ExitCode 'setup-build-env'
    SetupVsExitCode = Read-ExitCode 'setup-vs'
    DebugExitCode = Read-ExitCode 'Debug'
    ReleaseExitCode = Read-ExitCode 'Release'
    CandidateDebugExitCode = Read-ExitCode 'candidate-Debug'
    CandidateReleaseExitCode = Read-ExitCode 'candidate-Release'
    InfVerifWExitCode = Read-ExitCode 'InfVerif-w'
    SignMode = 'Off'
    CandidateInf = $inf
    InfSHA256Before = $infHashBefore
    InfSHA256After = $infHashAfter
    InfUnchanged = ($infHashBefore -eq $infHashAfter)
    Artifacts = $artifacts
    DriverInstallAttempted = $false
}
$summaryPath = Join-Path $EvidenceDirectory 'summary.json'
$summary | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $summaryPath -Encoding UTF8
$summary
