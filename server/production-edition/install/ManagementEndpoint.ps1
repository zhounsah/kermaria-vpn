# Pure validation/command authoring; does not bind a socket or modify SCM.
function Get-KermariaManagementEndpoint {
    param([Parameter(Mandatory)][string]$ManagementUrl)
    $endpoint=$null
    if (-not [Uri]::TryCreate($ManagementUrl,[UriKind]::Absolute,[ref]$endpoint) -or
        $endpoint.Scheme -notin @('http','https') -or $endpoint.Port -le 0 -or
        ($endpoint.Scheme -eq 'http' -and -not $endpoint.IsLoopback) -or
        $endpoint.UserInfo -ne '' -or $endpoint.AbsolutePath -ne '/' -or
        $endpoint.Query -ne '' -or $endpoint.Fragment -ne '' -or $ManagementUrl -match '["\s]') {
        throw 'Explicit stable HTTPS or loopback HTTP management authority required; port zero refused.'
    }
    $endpoint.GetLeftPart([UriPartial]::Authority)
}

function Get-KermariaManagementCommand {
    param([Parameter(Mandatory)][string]$Executable,[Parameter(Mandatory)][string]$DataDirectory,
        [Parameter(Mandatory)][string]$ManagementUrl)
    foreach($path in @($Executable,$DataDirectory)) {
        if (-not [IO.Path]::IsPathFullyQualified($path) -or $path -match '["\r\n]') { throw 'Explicit absolute service paths required.' }
    }
    $url=Get-KermariaManagementEndpoint $ManagementUrl
    '"'+$Executable+'" --windows-service true --data-dir "'+$DataDirectory+'" --management-url "'+$url+'"'
}
