#requires -Version 5.1
<#
.SYNOPSIS
  Kermaria VPN 0.8 RC1: verifies local build and contract gates only.
.DESCRIPTION
  This does not install a driver, alter VM/network settings, use credentials,
  sign binaries, or claim production readiness. Runs only in this worktree.
#>
[CmdletBinding()]
param([switch]$NoRestore)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$Repo = Split-Path -Parent $PSScriptRoot
$dotnet = (Get-Command dotnet -ErrorAction Stop).Source
$npm = (Get-Command npm.cmd -ErrorAction Stop).Source

function Invoke-Gate {
    param([string]$Name, [string]$Executable, [string[]]$Arguments, [string]$Directory = $Repo)
    Write-Output ('GATE_START ' + $Name)
    Push-Location -LiteralPath $Directory
    try {
        & $Executable @Arguments
        $code = $LASTEXITCODE
        if ($code -ne 0) { throw ('GATE_FAILED ' + $Name + ' exit=' + $code) }
        Write-Output ('GATE_PASS ' + $Name)
    }
    finally { Pop-Location }
}

$agent = 'windows/client/Kermaria.Agent/Kermaria.Agent.csproj'
$tests = 'windows/client/Kermaria.Agent.Tests/Kermaria.Agent.Tests.csproj'
$wpf = 'windows/client/Kermaria.L3Active.Client/Kermaria.L3Active.Client.csproj'
$api = 'server/control-api/Kermaria.ControlApi/Kermaria.ControlApi.csproj'
$apiTests = 'server/control-api/Kermaria.ControlApi.IntegrationTests/Kermaria.ControlApi.IntegrationTests.csproj'

try {
    if (-not $NoRestore) {
        foreach ($project in @($tests, $wpf, $apiTests)) {
            Invoke-Gate ('restore-' + (Split-Path -Leaf $project)) $dotnet @('restore', $project, '--ignore-failed-sources', '--nologo', '-v:q')
        }
    }
    foreach ($project in @($agent, $wpf, $api)) {
        Invoke-Gate ('build-' + (Split-Path -Leaf $project)) $dotnet @('build', $project, '-c', 'Release', '--no-restore', '--nologo', '-v:q')
    }
    foreach ($flag in @('--multiprotocol', '--native-socket-binding', '--protocol-selection', '--managed-local')) {
        Invoke-Gate ('agent-' + $flag) $dotnet @('run', '--project', $tests, '-c', 'Release', '--no-restore', '--', $flag)
    }
    Invoke-Gate 'agent-full' $dotnet @('run', '--project', $tests, '-c', 'Release', '--no-restore', '--no-build')
    Invoke-Gate 'api-native-hub-address-plan' $dotnet @('run', '--project', $apiTests, '-c', 'Release', '--no-restore', '--', '--native-hub-address-plan')
    Invoke-Gate 'web-contract-tests' $npm @('test') (Join-Path $Repo 'server\web')
    Write-Output 'RC1_CODE_GATE_PASS; native KVD2, Rust integration, PnP, installer qualification NOT asserted'
    exit 0
}
catch {
    Write-Error ('RC1_CODE_GATE_FAIL: ' + $_.Exception.Message)
    exit 1
}