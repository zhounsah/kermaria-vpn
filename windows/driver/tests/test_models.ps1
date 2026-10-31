param([string]$Compiler = 'clang')
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$prototype = Join-Path $root 'prototype'
$binary = Join-Path ([System.IO.Path]::GetTempPath()) ("kvp-model-{0}.exe" -f [guid]::NewGuid())
try {
    foreach ($case in @('adapter_model', 'ipc_frame')) {
        $sources = @((Join-Path $prototype 'frame_queue.c'), (Join-Path $prototype "$case.c"), (Join-Path $PSScriptRoot "${case}_test.c"))
        & $Compiler -std=c11 -Wall -Wextra -Werror -I $prototype @sources -o $binary
        if ($LASTEXITCODE -ne 0) { throw "Échec de compilation $case : $LASTEXITCODE" }
        & $binary
        if ($LASTEXITCODE -ne 0) { throw "Échec du test $case : $LASTEXITCODE" }
    }
} finally {
    if (Test-Path -LiteralPath $binary) { Remove-Item -LiteralPath $binary }
}
