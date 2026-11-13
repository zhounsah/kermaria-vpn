[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$root = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
$evidence = Join-Path $root 'lab/evidence/s11-s12-sol-terra-20261113'
$temporary = Join-Path $root '.codex/sol-validation'
New-Item -ItemType Directory -Force -Path $evidence, (Join-Path $temporary 'tmp') | Out-Null
$env:TEMP = Join-Path $temporary 'tmp'
$env:TMP = $env:TEMP
$env:DOTNET_CLI_HOME = Join-Path $temporary 'dotnet'
$env:NUGET_PACKAGES = Join-Path $temporary 'packages'
$env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
$env:DOTNET_NOLOGO = '1'
$env:npm_config_cache = Join-Path $temporary 'npm-cache'
$env:CARGO_TARGET_DIR = Join-Path $root 'target/s11-s12-sol'
$cargo = (Get-Command cargo -ErrorAction SilentlyContinue).Source
if (-not $cargo) { $cargo = Join-Path $env:USERPROFILE '.cargo/bin/cargo.exe' }
$results = [Collections.Generic.List[object]]::new()

function Invoke-Check([string]$Name, [string]$Executable, [string[]]$CommandArguments, [string]$WorkingDirectory = $root) {
    $started = [DateTimeOffset]::UtcNow
    Push-Location $WorkingDirectory
    try {
        $output = @(& $Executable @CommandArguments 2>&1)
        $code = $LASTEXITCODE
        # Preserve diagnostic lines; omit only trailing blank lines for Git.
        $last = $output.Count - 1
        while ($last -ge 0 -and [string]::IsNullOrWhiteSpace([string]$output[$last])) { $last-- }
        if ($last -ge 0) {
            $output[0..$last] | Out-File -LiteralPath (Join-Path $evidence "$Name.txt") -Encoding utf8
        }
        else { [IO.File]::WriteAllText((Join-Path $evidence "$Name.txt"), '') }
    }
    finally { Pop-Location }
    $results.Add([pscustomobject]@{
        name = $Name; executable = [IO.Path]::GetFileName($Executable); arguments = $CommandArguments
        workingDirectory = [IO.Path]::GetRelativePath($root, $WorkingDirectory)
        exitCode = $code; startedUtc = $started.ToString('o'); finishedUtc = [DateTimeOffset]::UtcNow.ToString('o')
    })
    $results | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $evidence 'validation.json') -Encoding utf8
    Write-Host "$Name : exit $code"
    if ($code -ne 0) {
        Get-Content -LiteralPath (Join-Path $evidence "$Name.txt") -Tail 30 | Write-Host
        throw "Validation locale échouée : $Name"
    }
}

# Only code contracts, doubles and local helper processes. No service, VM,
# signer, driver, route, NRPT, RRAS or production operation is invoked here.
Invoke-Check 'web-tests' 'npm.cmd' @('test') (Join-Path $root 'server/web')
Invoke-Check 'web-build' 'npm.cmd' @('run', 'build') (Join-Path $root 'server/web')
Invoke-Check 'agent-build' 'dotnet' @('build', 'windows/client/Kermaria.Agent.Tests/Kermaria.Agent.Tests.csproj', '-c', 'Release', '-warnaserror', '-v', 'quiet')
Invoke-Check 'protocol-selection' 'dotnet' @('run', '--no-build', '--project', 'windows/client/Kermaria.Agent.Tests/Kermaria.Agent.Tests.csproj', '-c', 'Release', '--', '--protocol-selection')
Invoke-Check 'multiprotocol' 'dotnet' @('run', '--no-build', '--project', 'windows/client/Kermaria.Agent.Tests/Kermaria.Agent.Tests.csproj', '-c', 'Release', '--', '--multiprotocol')
Invoke-Check 'always-on' 'dotnet' @('run', '--project', 'windows/client/Kermaria.Agent/AlwaysOn.Tests/AlwaysOn.Tests.csproj', '-c', 'Release')
Invoke-Check 'network-build' 'dotnet' @('build', 'windows/client/Kermaria.Client.Tests/Kermaria.Client.Tests.csproj', '-c', 'Release', '--artifacts-path', '.codex/s11b-temp/artifacts', '-warnaserror', '-v', 'quiet')
Invoke-Check 'network-rollback' 'dotnet' @('.codex/s11b-temp/artifacts/bin/Kermaria.Client.Tests/release/Kermaria.Client.Tests.dll', '--sprint11-2-network')
Invoke-Check 'ras-contracts' 'dotnet' @('run', '--project', 'windows/client/Kermaria.NativeRas.Tests/Kermaria.NativeRas.Tests.csproj', '-c', 'Release')
Invoke-Check 'rras-contracts' 'dotnet' @('run', '--project', 'windows/server/Kermaria.NativeGateway.Transport/Tests/Transport.Tests.csproj', '-c', 'Release')
Invoke-Check 'ha-tests' $cargo @('+stable-x86_64-pc-windows-gnu', 'test', '-p', 'kvp-ha-lab', '--offline', '--locked')
Invoke-Check 'ha-format' $cargo @('+stable-x86_64-pc-windows-gnu', 'fmt', '-p', 'kvp-ha-lab', '--', '--check')
Invoke-Check 'diff-check' 'git' @('diff', '--check')
Write-Host "PASS : $($results.Count) validations locales. Preuves : $evidence"
