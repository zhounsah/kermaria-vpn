param(
    [ValidateSet('Debug', 'Release')][string]$Configuration = 'Debug',
    [switch]$LabDataCandidate
)
$ErrorActionPreference = 'Stop'
if ($env:COMPUTERNAME -in @('RDC-07', 'SRV-01', 'KERMARIA-SRV-01')) {
    throw 'LAB_ONLY : construction WDK interdite sur RDC-07 et SRV-01 ; utiliser la VM de construction isolée autorisée.'
}
$msbuild = Get-Command msbuild.exe -ErrorAction SilentlyContinue
$compiler = Get-Command cl.exe -ErrorAction SilentlyContinue
if (-not $msbuild -or -not $compiler) {
    throw 'LAB_ONLY : ouvrir une invite développeur x64 Visual Studio avec SDK et WDK compatibles ; msbuild.exe ou cl.exe introuvable.'
}
$kitRoot = if ($env:WindowsSdkDir) { $env:WindowsSdkDir } else { Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10' }
$kitVersion = '10.0.26100.0'
foreach ($relative in @("Include\$kitVersion\km\ndis.h", "Lib\$kitVersion\km\x64\ndis.lib")) {
    $required = Join-Path $kitRoot $relative
    if (-not (Test-Path -LiteralPath $required -PathType Leaf)) {
        throw "LAB_ONLY : fichier WDK absent : $required ; vérifier la paire SDK/WDK et la cible x64."
    }
}
$project = Join-Path $PSScriptRoot 'KermariaVpnLab.vcxproj'
Write-Host 'LAB_ONLY : construction uniquement ; aucune installation, signature ou modification des protections.'
Write-Host ("Kit : {0} ; plateforme : {1}" -f $kitRoot, $kitVersion)
Write-Host ("Compilateur : {0} ; version fichier : {1}" -f $compiler.Source, (Get-Item $compiler.Source).VersionInfo.FileVersion)
Write-Host ("Empreinte SHA-256 du compilateur : {0}" -f (Get-FileHash -Algorithm SHA256 -LiteralPath $compiler.Source).Hash)
Write-Host ("Empreinte SHA-256 du projet : {0}" -f (Get-FileHash -Algorithm SHA256 -LiteralPath $project).Hash)
& $msbuild.Source -version -nologo
if ($LASTEXITCODE -ne 0) { throw "Échec de la lecture de version MSBuild : $LASTEXITCODE" }
$candidateProperty = if ($LabDataCandidate) { '/p:KvpLabDataCandidate=true' } else { '/p:KvpLabDataCandidate=false' }
if ($LabDataCandidate) { Write-Host 'LAB_ONLY : candidat de données isolé, sans INF compatible et non installable.' }
& $msbuild.Source $project /m /nologo /p:Configuration=$Configuration /p:Platform=x64 /p:WindowsTargetPlatformVersion=10.0.26100.0 $candidateProperty
if ($LASTEXITCODE -ne 0) { throw "Échec de construction WDK : $LASTEXITCODE" }
Write-Host 'Construction terminée ; le résultat reste un squelette non qualifié et non installable.'
