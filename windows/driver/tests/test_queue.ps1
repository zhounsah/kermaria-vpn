param([string]$Compiler = 'clang')
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$binary = Join-Path ([System.IO.Path]::GetTempPath()) ("kvp-queue-test-{0}.exe" -f [guid]::NewGuid())
try {
    & $Compiler -std=c11 -Wall -Wextra -Werror -I (Join-Path $root 'prototype') `
        (Join-Path $root 'prototype/frame_queue.c') (Join-Path $PSScriptRoot 'frame_queue_test.c') -o $binary
    if ($LASTEXITCODE -ne 0) { throw "Échec de compilation des tests : $LASTEXITCODE" }
    & $binary
    if ($LASTEXITCODE -ne 0) { throw "Échec des tests : $LASTEXITCODE" }
} finally {
    if (Test-Path -LiteralPath $binary) { Remove-Item -LiteralPath $binary }
}
