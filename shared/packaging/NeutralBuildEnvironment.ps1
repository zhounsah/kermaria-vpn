# Build-process settings only. Not a runtime profile or a distributed payload.
function Set-KermariaNeutralBuildEnvironment {
    param([Parameter(Mandatory)][string]$RepositoryRoot)
    $root=[IO.Path]::GetFullPath($RepositoryRoot).TrimEnd('\','/')
    $prefixes=@($root,$root.Replace('\','/'))
    if($env:USERPROFILE){$prefixes+=@($env:USERPROFILE,$env:USERPROFILE.Replace('\','/'))}
    $flags=@($prefixes|Select-Object -Unique|ForEach-Object{"--remap-path-prefix=$_=/_build/kermaria"})
    # Encoded flags preserve paths containing spaces as individual rustc args.
    $env:CARGO_ENCODED_RUSTFLAGS=$flags -join [char]31
    $env:DOTNET_GENERATE_ASPNET_CERTIFICATE='false'
    $env:DOTNET_CLI_TELEMETRY_OPTOUT='1'
}
