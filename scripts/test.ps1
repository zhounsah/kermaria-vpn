$ErrorActionPreference = 'Stop'
Push-Location (Join-Path $PSScriptRoot '..')
try {
    cargo fmt --all -- --check
    if ($LASTEXITCODE -ne 0) { throw 'Échec du formatage' }
    cargo clippy --workspace --all-targets --locked -- -D warnings
    if ($LASTEXITCODE -ne 0) { throw 'Échec de clippy' }
    cargo test --workspace --locked
    if ($LASTEXITCODE -ne 0) { throw 'Échec des tests' }
} finally { Pop-Location }
