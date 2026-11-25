param([Parameter(Mandatory)][string]$CompilerDll)
$ErrorActionPreference = 'Stop'
$dll = (Resolve-Path -LiteralPath $CompilerDll).Path
$root = (Resolve-Path (Join-Path $PSScriptRoot '../../..')).Path
$source = Join-Path $root 'crates/kvp-server/tests/ssl_tls_fabric.rs'
$generated = Join-Path $PSScriptRoot '.generated'
[IO.Directory]::CreateDirectory($generated) | Out-Null
$fixture = [IO.File]::ReadAllText($source)
$extension = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'extension.rs'))
[IO.File]::WriteAllText((Join-Path $generated 'managed_tls.rs'), $fixture + "`n" + $extension, [Text.UTF8Encoding]::new($false))
$oldDll = $env:KVP_FIXTURE_COMPILER_DLL
$oldRoot = $env:KVP_FIXTURE_LAB_ROOT
$oldTarget = $env:CARGO_TARGET_DIR
try {
    $env:KVP_FIXTURE_COMPILER_DLL = $dll
    $env:KVP_FIXTURE_LAB_ROOT = $PSScriptRoot
    $env:CARGO_TARGET_DIR = Join-Path $PSScriptRoot '../.build-cache'
    $cargo = (Get-Command cargo -ErrorAction SilentlyContinue).Source
    if (-not $cargo) { $cargo = Join-Path $env:USERPROFILE '.cargo/bin/cargo.exe' }
    & $cargo test --offline --manifest-path (Join-Path $PSScriptRoot 'Cargo.toml') --test managed_tls managed_compiler_bytes_are_signed_observed_and_used_by_tls -- --exact --nocapture
    if ($LASTEXITCODE -ne 0) { throw 'Managed TLS fixture failed' }
} finally {
    $env:KVP_FIXTURE_COMPILER_DLL = $oldDll
    $env:KVP_FIXTURE_LAB_ROOT = $oldRoot
    $env:CARGO_TARGET_DIR = $oldTarget
}
