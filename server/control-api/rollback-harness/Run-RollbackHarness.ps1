param(
    [Parameter(Mandatory)][string]$Artifacts,
    [Parameter(Mandatory)][string]$Evidence,
    [Parameter(Mandatory)][string]$RunDirectory
)
$ErrorActionPreference = 'Stop'
$expectedEvidence = 'A157968107312585FF000EF055C8B34F7866E08E53B430C6230B11335276E842'
$expectedNormal = 'D19FDBB68265C907B644E83B7E6CF270B6C7772605BCD4554A8E3ABB9A21B37C'
$expectedRollback = 'A0C11B364AD7FC020EC6D56271FC8B51C85EE48D735D172A515F80B568F280AB'
$Artifacts = [IO.Path]::GetFullPath($Artifacts)
$Evidence = [IO.Path]::GetFullPath($Evidence)
$RunDirectory = [IO.Path]::GetFullPath($RunDirectory)
if (Test-Path -LiteralPath $RunDirectory) { throw 'Le répertoire de test doit être nouveau.' }
if ((Get-Item -LiteralPath $Evidence).Length -ne 656 -or (Get-FileHash -LiteralPath $Evidence -Algorithm SHA256).Hash -ne $expectedEvidence) { throw 'Preuve DEV différente.' }
$normalDll = Join-Path $Artifacts 'api-normal\Kermaria.ControlApi.dll'
$rollbackDll = Join-Path $Artifacts 'api-repli\Kermaria.ControlApi.dll'
if ((Get-FileHash -LiteralPath $normalDll).Hash -ne $expectedNormal -or (Get-FileHash -LiteralPath $rollbackDll).Hash -ne $expectedRollback) { throw 'DLL publiées différentes.' }
$project = Join-Path $PSScriptRoot 'RollbackHarness.csproj'
$build = Join-Path $RunDirectory 'build'
$fixture = Join-Path $RunDirectory 'fixture-LAB_ONLY'
New-Item -ItemType Directory -Path $fixture -Force | Out-Null
try {
    & dotnet build $project -c Release "-p:PublishedApiDll=$normalDll" -o $build
    if ($LASTEXITCODE -ne 0) { throw 'Construction du harness impossible.' }
    foreach ($mode in @('normal','repli')) {
        $target = Join-Path $RunDirectory $mode
        Copy-Item -LiteralPath $build -Destination $target -Recurse
        $dll = if ($mode -eq 'normal') { $normalDll } else { $rollbackDll }
        Copy-Item -LiteralPath $dll -Destination (Join-Path $target 'Kermaria.ControlApi.dll') -Force
    }
    $steps = @(
        @{ phase='normal-create'; mode='normal'; hash=$expectedNormal },
        @{ phase='rollback-write'; mode='repli'; hash=$expectedRollback },
        @{ phase='normal-verify'; mode='normal'; hash=$expectedNormal },
        @{ phase='rollback-verify'; mode='repli'; hash=$expectedRollback }
    )
    foreach ($step in $steps) {
        $copy = Join-Path $RunDirectory ($step.phase + '-dev-copy.jsonl')
        Copy-Item -LiteralPath $Evidence -Destination $copy
        $runner = Join-Path (Join-Path $RunDirectory $step.mode) 'Kermaria.ControlApi.IntegrationTests.dll'
        $lines = @(& dotnet $runner $step.phase $fixture $step.hash $copy 2>&1)
        $code = $LASTEXITCODE
        $lines | Tee-Object -FilePath (Join-Path $RunDirectory ($step.phase + '.log'))
        if ($code -ne 0) { throw "Échec $($step.phase) ($code)." }
        if ((Get-FileHash -LiteralPath $copy).Hash -ne $expectedEvidence) { throw 'Copie DEV modifiée.' }
    }
    if ((Get-FileHash -LiteralPath $Evidence).Hash -ne $expectedEvidence) { throw 'Preuve DEV originale modifiée.' }
    Write-Output 'PASS : quatre processus, DLL publiées, mêmes journaux et copie DEV non modifiée.'
} finally {
    # Only the disposable, harness-created fixture key is removed; journals are retained as evidence.
    $key = Join-Path $fixture 'fixture-key.pk8'
    if (Test-Path -LiteralPath $key -PathType Leaf) { Remove-Item -LiteralPath $key }
}
