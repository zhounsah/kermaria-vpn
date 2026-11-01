param(
    [string]$LlvmBin = (Join-Path $env:TEMP 'kermaria-llvm-mingw\llvm-mingw-20261020-ucrt-x86_64\bin'),
    [string]$RustToolchain = '1.88.0'
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
if (-not (Test-Path -LiteralPath (Join-Path $LlvmBin 'clang.exe'))) { throw 'Chaîne clang llvm-mingw absente.' }
$cargo = Join-Path $env:USERPROFILE '.cargo\bin\cargo.exe'
if (-not (Test-Path -LiteralPath $cargo)) { throw 'Cargo absent.' }
$priorPath = $env:PATH
$priorCc = $env:CC
$priorLinker = $env:CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER
$priorRustFlags = $env:RUSTFLAGS
Push-Location $root
try {
    $env:PATH = "$LlvmBin;$env:USERPROFILE\.cargo\bin;$priorPath"
    $env:CC = 'clang'
    $env:CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER = 'clang'
    $env:RUSTFLAGS = '-C link-self-contained=yes'
    & $cargo "+$RustToolchain" build -p kvp-transport-quic --bin interop_server --offline --locked
    if ($LASTEXITCODE -ne 0) { throw "Compilation Rust échouée : $LASTEXITCODE" }
    & dotnet run --project 'lab/interop/Interop.csproj' -c Release -- (Join-Path $root 'target\debug\interop_server.exe')
    if ($LASTEXITCODE -ne 0) { throw "Essai interop échoué : $LASTEXITCODE" }
} finally {
    $env:PATH = $priorPath
    $env:CC = $priorCc
    $env:CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER = $priorLinker
    $env:RUSTFLAGS = $priorRustFlags
    Pop-Location
}
