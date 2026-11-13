# LAB_ONLY - model the CMD exit-code guard; no WDK, VM, network, or driver action.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$runner = Join-Path $repo 'scripts\WDK-DataTrial-Run-LAB.cmd'
$source = [IO.File]::ReadAllText($runner, [Text.Encoding]::ASCII)
$needle = 'if not "%RC%"=="0" exit /b 21'
if (-not $source.Contains($needle)) { throw 'Negative-code-safe Debug guard is missing' }
if (-not $source.Contains('if not "%RC%"=="0" exit /b 31')) { throw 'Release guard is missing' }
if ($source.Contains('if errorlevel 1 exit /b 21')) { throw 'Old fragile guard detected' }
if ($source.IndexOf($needle) -ge $source.IndexOf(' /p:Configuration=Release ')) { throw 'Release could start before Debug guard' }
$temp = Join-Path $env:TEMP ('kvp-runner-guard-' + [guid]::NewGuid().ToString('N'))
[IO.Directory]::CreateDirectory($temp) | Out-Null
try {
    foreach ($code in @(-1,1,0)) {
        $dir = Join-Path $temp ('rc_' + $code)
        [IO.Directory]::CreateDirectory($dir) | Out-Null
        $rcFile = Join-Path $dir 'Debug.exitcode'
        $releaseMarker = Join-Path $dir 'Release.was-run'
        $bat = Join-Path $dir 'guard.cmd'
        $lines = @(
            '@echo off',
            'setlocal EnableExtensions DisableDelayedExpansion',
            ('cmd.exe /d /c exit /b ' + $code),
            'set "RC=%ERRORLEVEL%"',
            ('> "' + $rcFile + '" echo(%RC%'),
            $needle,
            ('> "' + $releaseMarker + '" echo(release-was-run'),
            'exit /b 0'
        )
        [IO.File]::WriteAllText($bat, (($lines -join "`r`n") + "`r`n"), [Text.Encoding]::ASCII)
        & $env:ComSpec /d /c $bat | Out-Null
        $actual = $LASTEXITCODE
        $expected = if ($code -eq 0) { 0 } else { 21 }
        if ($actual -ne $expected) { throw "Unexpected batch exit $actual for simulated $code" }
        if ((Get-Content $rcFile -Raw).Trim() -ne [string]$code) { throw "Lost signed exit code $code" }
        if ((Test-Path $releaseMarker) -ne ($code -eq 0)) { throw "Release guard failed for $code" }
        Write-Output ('PASS simulated Debug exit ' + $code + ' : campaign exit ' + $actual)
    }
    Write-Output 'PASS: negative and positive exit codes block Release; zero permits it'
} finally {
    if (Test-Path $temp) { Remove-Item -LiteralPath $temp -Recurse -Force }
}
