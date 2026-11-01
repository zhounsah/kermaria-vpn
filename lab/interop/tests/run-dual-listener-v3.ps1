param(
    [string]$LlvmBin = (Join-Path $env:TEMP 'kermaria-llvm-mingw\llvm-mingw-20261020-ucrt-x86_64\bin'),
    [string]$RustToolchain = '1.88.0',
    [string]$TargetDir = (Join-Path $env:TEMP 'kvp-dual-listener-v3-target')
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSScriptRoot))
$cargo = Join-Path $env:USERPROFILE '.cargo\bin\cargo.exe'
if (-not (Test-Path -LiteralPath (Join-Path $LlvmBin 'clang.exe'))) { throw 'Chaîne clang llvm-mingw absente.' }
if (-not (Test-Path -LiteralPath $cargo)) { throw 'Cargo absent.' }
$priorPath = $env:PATH
$priorCc = $env:CC
$priorLinker = $env:CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER
$priorRustFlags = $env:RUSTFLAGS
$priorTarget = $env:CARGO_TARGET_DIR
Push-Location $root
try {
    $env:PATH = "$LlvmBin;$env:USERPROFILE\.cargo\bin;$priorPath"
    $env:CC = 'clang'
    $env:CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER = 'clang'
    $env:RUSTFLAGS = '-C link-self-contained=yes'
    $env:CARGO_TARGET_DIR = $TargetDir
    & $cargo "+$RustToolchain" build -p kvp-server --bin kvp-server-lab --offline --locked
    if ($LASTEXITCODE -ne 0) { throw "Compilation serveur Windows échouée : $LASTEXITCODE" }
    $server = Join-Path $TargetDir 'debug\kvp-server-lab.exe'
    & dotnet run --project (Join-Path $PSScriptRoot 'DualListenerV3.csproj') -c Release -- (Join-Path $PSScriptRoot 'dual_listener_v3_server.py') $server
    if ($LASTEXITCODE -ne 0) { throw "Interop Windows natif échouée : $LASTEXITCODE" }
} finally {
    $env:PATH = $priorPath
    $env:CC = $priorCc
    $env:CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER = $priorLinker
    $env:RUSTFLAGS = $priorRustFlags
    $env:CARGO_TARGET_DIR = $priorTarget
    Pop-Location
}
