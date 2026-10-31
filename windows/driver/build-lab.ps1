param(
    [ValidateSet('Debug', 'Release')][string]$Configuration = 'Debug'
)
$ErrorActionPreference = 'Stop'
$msbuild = Get-Command msbuild.exe -ErrorAction SilentlyContinue
$compiler = Get-Command cl.exe -ErrorAction SilentlyContinue
if (-not $msbuild -or -not $compiler) {
    throw 'LAB_ONLY : ouvrir une invite développeur x64 Visual Studio avec SDK et WDK compatibles ; msbuild.exe ou cl.exe introuvable.'
}
$project = Join-Path $PSScriptRoot 'KermariaVpnLab.vcxproj'
Write-Host 'LAB_ONLY : construction uniquement ; aucune installation, signature ou modification des protections.'
Write-Host ("Compilateur : {0} ; version fichier : {1}" -f $compiler.Source, (Get-Item $compiler.Source).VersionInfo.FileVersion)
& $msbuild.Source -version -nologo
if ($LASTEXITCODE -ne 0) { throw "Échec de la lecture de version MSBuild : $LASTEXITCODE" }
& $msbuild.Source $project /m /nologo /p:Configuration=$Configuration /p:Platform=x64 /p:WindowsTargetPlatformVersion=10.0.26100.0
if ($LASTEXITCODE -ne 0) { throw "Échec de construction WDK : $LASTEXITCODE" }
Write-Host 'Construction terminée ; le résultat reste un squelette non qualifié et non installable.'
