param([Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{40}$')][string]$ExpectedCommit,[switch]$PassThru)
$ErrorActionPreference='Stop'
$root=(Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
. (Join-Path $PSScriptRoot 'PackageInputs.ps1')
. (Join-Path $root 'shared/packaging/SourceState.ps1')
$state=Get-KermariaSourceState -RepositoryRoot $root -ExpectedCommit $ExpectedCommit -SourcePaths (Get-ServerBuildSourcePaths)
if($PassThru){$state}else{"Committed product sources verified on main: $($state.commit); unrelated user WIP preserved."}