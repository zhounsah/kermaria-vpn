$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot '../NeutralBuildEnvironment.ps1')
$originalFlags=$env:CARGO_ENCODED_RUSTFLAGS
$originalCertificate=$env:DOTNET_GENERATE_ASPNET_CERTIFICATE
$originalTelemetry=$env:DOTNET_CLI_TELEMETRY_OPTOUT
try {
    Set-KermariaNeutralBuildEnvironment -RepositoryRoot 'C:\Build Folder\Generic Product'
    $flags=@($env:CARGO_ENCODED_RUSTFLAGS.Split([char]31))
    if($flags.Count -lt 2 -or $flags -notcontains '--remap-path-prefix=C:\Build Folder\Generic Product=/_build/kermaria' -or
       $flags -notcontains '--remap-path-prefix=C:/Build Folder/Generic Product=/_build/kermaria' -or
       $env:DOTNET_GENERATE_ASPNET_CERTIFICATE -cne 'false' -or $env:DOTNET_CLI_TELEMETRY_OPTOUT -cne '1') { throw 'Neutral build argument encoding failed' }
    Write-Output 'PASS: explicit path remapping preserves spaces and both separators; SDK certificate generation disabled; no compiler, certificate or signing operation.'
} finally {
    $env:CARGO_ENCODED_RUSTFLAGS=$originalFlags
    $env:DOTNET_GENERATE_ASPNET_CERTIFICATE=$originalCertificate
    $env:DOTNET_CLI_TELEMETRY_OPTOUT=$originalTelemetry
}
