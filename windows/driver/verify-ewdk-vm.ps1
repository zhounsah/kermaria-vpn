param(
    [Parameter(Mandatory)][string]$EwdkIso,
    [Parameter(Mandatory)][string]$EvidenceDirectory,
    [ValidateSet('Debug', 'Release')][string]$Configuration = 'Debug'
)
$ErrorActionPreference = 'Stop'
if ($env:COMPUTERNAME -in @('RDC-07', 'SRV-01', 'KERMARIA-SRV-01')) {
    throw 'LAB_ONLY : exécution interdite sur RDC-07 et SRV-01 ; utiliser la VM de construction isolée autorisée.'
}
$mediaIsFile = Test-Path -LiteralPath $EwdkIso -PathType Leaf
$mediaIsMounted = (Test-Path -LiteralPath $EwdkIso -PathType Container) -and
    (Test-Path -LiteralPath (Join-Path $EwdkIso 'LaunchBuildEnv.cmd') -PathType Leaf)
if (-not $mediaIsFile -and -not $mediaIsMounted) {
    throw 'Média EWDK introuvable : fournir le fichier ISO ou la racine du lecteur monté contenant LaunchBuildEnv.cmd.'
}
if (Test-Path -LiteralPath $EvidenceDirectory) { throw 'Le répertoire de preuves existe déjà ; choisir un nouveau chemin.' }
$msbuild = Get-Command msbuild.exe -ErrorAction SilentlyContinue
$compiler = Get-Command cl.exe -ErrorAction SilentlyContinue
$infverif = Get-Command infverif.exe -ErrorAction SilentlyContinue
if (-not $infverif -and $env:WindowsSdkDir) {
    $path = Join-Path $env:WindowsSdkDir 'Tools\10.0.26100.0\x64\InfVerif.exe'
    if (Test-Path -LiteralPath $path -PathType Leaf) { $infverif = Get-Item -LiteralPath $path }
}
if (-not $msbuild -or -not $compiler -or -not $infverif) {
    throw 'LAB_ONLY : MSBuild, MSVC ou InfVerif introuvable. Initialiser la chaîne EWDK 26100 dans la VM.'
}
$verifierPath = if ($infverif.Source) { $infverif.Source } else { $infverif.FullName }
$repo = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '../..')).Path
$head = (& git -C $repo rev-parse --verify HEAD)
if ($LASTEXITCODE -ne 0) { throw 'Commit Git introuvable.' }
$driverChanges = @(& git -C $repo status --porcelain --untracked-files=all -- windows/driver)
if ($LASTEXITCODE -ne 0 -or $driverChanges.Count -ne 0) { throw 'Sources du pilote modifiées ou non suivies : figer le commit avant la vérification.' }
New-Item -ItemType Directory -Path $EvidenceDirectory -ErrorAction Stop | Out-Null
$evidence = (Resolve-Path -LiteralPath $EvidenceDirectory).Path
$transcript = Join-Path $evidence 'verification-ewdk.log'
$inf = Join-Path $evidence 'KermariaVpnLab.inf'
Start-Transcript -LiteralPath $transcript | Out-Null
try {
    Write-Host 'LAB_ONLY : compilation et analyse INF ; aucune signature ou installation.'
    Write-Host ("Machine : {0}; Windows : {1}; commit : {2}" -f $env:COMPUTERNAME, [Environment]::OSVersion.VersionString, $head)
    $media = Get-Item -LiteralPath $EwdkIso
    if ($mediaIsFile) {
        Write-Host ("ISO : {0}; taille : {1} octets; modification : {2:o}; empreinte non recalculée" -f $media.FullName, $media.Length, $media.LastWriteTime)
    } else {
        Write-Host ("Racine du média monté : {0}; LaunchBuildEnv.cmd présent; identité du média non vérifiée; aucun hash ISO" -f $media.FullName)
    }
    foreach ($tool in @($msbuild.Source, $compiler.Source, $verifierPath)) {
        $item = Get-Item -LiteralPath $tool
        Write-Host ("Outil : {0}; version : {1}; SHA-256 : {2}" -f $tool, $item.VersionInfo.FileVersion, (Get-FileHash -LiteralPath $tool -Algorithm SHA256).Hash)
    }
    & $msbuild.Source -version -nologo
    if ($LASTEXITCODE -ne 0) { throw 'Lecture version MSBuild échouée.' }
    & $compiler.Source /Bv
    # cl /Bv without a source may return a nonzero status; the version is still logged.
    & (Join-Path $PSScriptRoot 'build-lab.ps1') -Configuration $Configuration
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'package/KermariaVpnLab.inx') -Destination $inf
    & $verifierPath /w /v $inf
    if ($LASTEXITCODE -ne 0) { throw "InfVerif /w a échoué : $LASTEXITCODE" }
    Write-Host 'Compilation et InfVerif terminés ; aucun paquet, catalogue ou signature ne sont démontrés.'
} finally {
    Stop-Transcript | Out-Null
}
