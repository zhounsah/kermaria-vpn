# Test local LAB_ONLY du paquet Windows, sans connexion ni certificat.
[CmdletBinding()]
param(
    [string]$OutputRoot = (Join-Path ([IO.Path]::GetTempPath()) ('kvp-p10-quic-publish-' + [Guid]::NewGuid().ToString('N')))
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if (Test-Path -LiteralPath $OutputRoot) { throw 'Le dossier de test doit être neuf.' }
$published = Join-Path $OutputRoot 'published'
$withoutNative = Join-Path $OutputRoot 'without-msquic'
New-Item -ItemType Directory -Path $published, $withoutNative | Out-Null

& dotnet publish (Join-Path $PSScriptRoot 'Phase10Client.csproj') -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -warnaserror -o $published --nologo
if ($LASTEXITCODE -ne 0) { throw "Publication échouée : $LASTEXITCODE" }
$exe = Join-Path $published 'Phase10Client.exe'
$native = Join-Path $published 'msquic.dll'
if (!(Test-Path -LiteralPath $native -PathType Leaf)) { throw 'msquic.dll absente du paquet.' }

$check = @(& $exe --check-quic)
$checkExit = $LASTEXITCODE
$check | Write-Output
if ($checkExit -ne 0 -or !($check -match 'quic_disponible=True')) {
    throw "QUIC local indisponible : $checkExit. Vérifier OS, IPv6 et chargement natif."
}
& $exe --self-test
if ($LASTEXITCODE -ne 0) { throw 'Autotest du client publié échoué.' }

# A fresh process must refuse QUIC if only the EXE is delivered. The complete
# package stays intact; no native module is removed from a running process.
$missingExe = Join-Path $withoutNative 'Phase10Client.exe'
Copy-Item -LiteralPath $exe -Destination $missingExe
$missing = @(& $missingExe --check-quic)
$missingExit = $LASTEXITCODE
$missing | Write-Output
if ($missingExit -ne 2 -or !($missing -match 'quic_disponible=False') -or
    !($missing -match 'Unable to load MsQuic')) {
    throw "Refus attendu sans DLL non observé : $missingExit"
}

Get-FileHash -LiteralPath $exe, $native -Algorithm SHA256 | Format-List Path, Hash
Write-Output "OK LAB_ONLY : paquet avec DLL disponible, EXE seul refusé, autotests réussis. Preuves locales : $OutputRoot"
exit 0
