param([switch]$RegressionsOnly)
$ErrorActionPreference = 'Stop'
$agentRoot = Split-Path -Parent $PSScriptRoot
$artifacts = Join-Path $agentRoot 'artifacts/always-on-tests'
$settings = @{
    TEMP = Join-Path $artifacts 'temp'
    TMP = Join-Path $artifacts 'temp'
    DOTNET_CLI_HOME = Join-Path $artifacts 'dotnet-home'
    NUGET_PACKAGES = Join-Path $artifacts 'packages'
    DOTNET_CLI_TELEMETRY_OPTOUT = '1'
    DOTNET_NOLOGO = '1'
}
$previous = @{}
try {
    foreach ($name in $settings.Keys) {
        $previous[$name] = [Environment]::GetEnvironmentVariable($name, 'Process')
        [Environment]::SetEnvironmentVariable($name, $settings[$name], 'Process')
    }
    foreach ($name in 'TEMP', 'DOTNET_CLI_HOME', 'NUGET_PACKAGES') {
        New-Item -ItemType Directory -Force -Path $settings[$name] | Out-Null
    }
    $testArguments = @()
    if ($RegressionsOnly) { $testArguments += '--regressions-only' }
    & dotnet run --project (Join-Path $PSScriptRoot 'AlwaysOn.Tests.csproj') --configuration Release -- @testArguments
    $result = $LASTEXITCODE
}
finally {
    foreach ($name in $previous.Keys) {
        [Environment]::SetEnvironmentVariable($name, $previous[$name], 'Process')
    }
}
exit $result
