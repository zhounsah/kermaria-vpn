#requires -Version 7.2
[CmdletBinding()]
param([ValidateSet('Validate','Install')][string]$Operation='Validate',
 [Parameter(Mandatory)][string]$Bundle,[Parameter(Mandatory)][string]$ExpectedCommit,
 [Parameter(Mandatory)][ValidatePattern('^[A-Fa-f0-9]{64}$')][string]$ExpectedSignerCertificateSha256,
 [string]$OwnerApproval,[string]$OwnerApprovalSha256, # Deprecated compatibility parameters; ignored.
 [Parameter(Mandatory)][string]$ReleaseDirectory,[Parameter(Mandatory)][string]$DataDirectory,
 [Parameter(Mandatory)][string]$ManagementUrl,[switch]$PreserveExistingData)
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'ManagementEndpoint.ps1')
$managementEndpoint=Get-KermariaManagementEndpoint $ManagementUrl
if(-not $IsWindows){throw 'Windows server required'}
foreach($p in @($Bundle,$ReleaseDirectory,$DataDirectory)){if(-not [IO.Path]::IsPathFullyQualified($p) -or $p.StartsWith('\\') -or $p -match '["\r\n]'){throw 'Explicit local paths required'}}
$packageLock=[IO.File]::Open($Bundle,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
try {
& (Join-Path $PSScriptRoot 'Verify-ProductionBundle.ps1') -Bundle $Bundle -ExpectedCommit $ExpectedCommit -ExpectedSignerCertificateSha256 $ExpectedSignerCertificateSha256|Out-Null
if(Get-Service -Name KermariaVpnServerManagement -ErrorAction SilentlyContinue){throw 'Existing service must be handled by separately approved maintenance, not overwritten'}
$releasePath=[IO.Path]::GetFullPath($ReleaseDirectory).TrimEnd('\','/')
$dataPath=[IO.Path]::GetFullPath($DataDirectory).TrimEnd('\','/')
if((Test-Path -LiteralPath $ReleaseDirectory) -or $releasePath -ieq $dataPath -or
 $dataPath.StartsWith($releasePath+'\',[StringComparison]::OrdinalIgnoreCase) -or
 $releasePath.StartsWith($dataPath+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'Fresh release and separate preserved data directory required'}
$existingData=$false
if(Test-Path -LiteralPath $DataDirectory -ErrorAction Stop){
 $dataItem=Get-Item -LiteralPath $DataDirectory -Force -ErrorAction Stop
 if(-not $dataItem.PSIsContainer){throw 'DataDirectory must be a directory'}
 $existingData=@(Get-ChildItem -LiteralPath $DataDirectory -Force -ErrorAction Stop | Select-Object -First 1).Count -gt 0
 if($existingData -and -not $PreserveExistingData){throw 'DataDirectory is not empty; specify PreserveExistingData to reuse it'}
}
$networkObjects=if($existingData){$null}else{,@()}
if($Operation -eq 'Validate'){$status=if($existingData){'DATA_REUSE_INSTALL_PREFLIGHT_ONLY'}else{'EMPTY_INSTALL_PREFLIGHT_ONLY'};[pscustomobject]@{status=$status;managementUrl=$managementEndpoint;dataAdmission=$false;networkObjects=$networkObjects;servicesChanged=$false};return}
$principal=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if(-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Elevated administrator required'}
# No certificate, policy, hub, pool, client, DNS, DHCP, route or tunnel file is
# provisioned. Existing data and trust/replay stores are never copied or reset.
New-Item -ItemType Directory -Path $ReleaseDirectory|Out-Null
& icacls.exe $ReleaseDirectory /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F'|Out-Null
if($LASTEXITCODE -ne 0){throw 'Release ACL failed'}
Expand-Archive -LiteralPath $Bundle -DestinationPath $ReleaseDirectory
$manifest=Get-Content (Join-Path $ReleaseDirectory 'manifest.json') -Raw|ConvertFrom-Json
foreach($file in $manifest.files){if((Get-FileHash -LiteralPath (Join-Path $ReleaseDirectory $file.path)).Hash -ine $file.sha256){throw 'Extracted payload differs from held verified archive'}}
$executable=Join-Path $ReleaseDirectory 'api/Kermaria.ControlApi.exe'
$binary=Get-KermariaManagementCommand -Executable $executable -DataDirectory ([IO.Path]::GetFullPath($DataDirectory)) -ManagementUrl $managementEndpoint
New-Service -Name KermariaVpnServerManagement -DisplayName 'Kermaria VPN' -BinaryPathName $binary -StartupType Manual -ErrorAction Stop|Out-Null
$status=if($existingData){'DATA_REUSE_CONSOLE_SERVICE_REGISTERED_NOT_STARTED'}else{'EMPTY_CONSOLE_SERVICE_REGISTERED_NOT_STARTED'}
[pscustomobject]@{status=$status;managementUrl=$managementEndpoint;dataAdmission=$false;networkObjects=$networkObjects;dataPreserved=$true;nativeVpnQualified=$false}

} finally {$packageLock.Dispose()}
