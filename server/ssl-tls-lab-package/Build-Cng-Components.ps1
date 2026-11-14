param([Parameter(Mandatory)][string]$WorkDirectory,[Parameter(Mandatory)][string]$NugetPackages,[Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{40}$')][string]$ExpectedCommit,[ValidatePattern('^[0-9]+\.[0-9]+\.[0-9]+$')][string]$Version='0.9.1')
$ErrorActionPreference='Stop'
$root=(Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$work=[IO.Path]::GetFullPath($WorkDirectory)
$parent=[IO.Path]::GetFullPath((Join-Path $root '../..'))
if([IO.Path]::GetDirectoryName($work) -ine $parent -or [IO.Path]::GetFileName($work) -notmatch '^g8-server-cng-[A-Za-z0-9-]+$'){throw 'Dedicated CNG work directory under project .codex required.'}
if((& git -C $root rev-parse HEAD).Trim() -cne $ExpectedCommit){throw 'HEAD differs from ExpectedCommit.'}
if(!(Test-Path $NugetPackages -PathType Container)){throw 'NuGet cache missing.'}
foreach($name in @('dotnet-api','dotnet-crl','dotnet-host','publish-api','publish-crl','publish-host')){if(Test-Path (Join-Path $work $name)){throw "Fresh build output required: $name"}}
$env:DOTNET_CLI_HOME=Join-Path $work 'dotnet-home'
$env:TEMP=Join-Path $work 'tmp'
$env:TMP=$env:TEMP
New-Item -ItemType Directory -Force $env:DOTNET_CLI_HOME,$env:TEMP | Out-Null
$env:CARGO_TARGET_DIR=Join-Path $work 'cargo'; $env:NUGET_PACKAGES=[IO.Path]::GetFullPath($NugetPackages)
Push-Location $root
try {
 & "$env:USERPROFILE\.cargo\bin\cargo.exe" build -p kvp-server --bin kvp-server-tls-windows --locked --offline
 if($LASTEXITCODE){throw 'Rust build failed.'}
 foreach($item in @(@('server/control-api/Kermaria.ControlApi/Kermaria.ControlApi.csproj','api'),@('server/pki/CrlService/CrlService.csproj','crl'),@('server/ssl-tls-service-host/TlsServiceHost.csproj','host'))){
  & dotnet publish $item[0] -c Release -r win-x64 --self-contained false --artifacts-path (Join-Path $work ('dotnet-'+$item[1])) -o (Join-Path $work ('publish-'+$item[1])) -p:Version=$Version -p:UseSharedCompilation=false
  if($LASTEXITCODE){throw 'Publish failed.'}
 }
} finally {Pop-Location}
