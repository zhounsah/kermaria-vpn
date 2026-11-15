#requires -Version 7.2
[CmdletBinding()]
param([ValidateSet('Validate','Install')][string]$Operation='Validate',
 [Parameter(Mandatory)][string]$Bundle,[Parameter(Mandatory)][string]$ExpectedCommit,
 [Parameter(Mandatory)][ValidatePattern('^[A-Fa-f0-9]{64}$')][string]$ExpectedSignerCertificateSha256,
 [Parameter(Mandatory)][string]$OwnerApproval,[Parameter(Mandatory)][ValidatePattern('^[A-Fa-f0-9]{64}$')][string]$OwnerApprovalSha256,
 [Parameter(Mandatory)][string]$ReleaseDirectory,[Parameter(Mandatory)][string]$DataDirectory,
 [Parameter(Mandatory)][string]$ManagementUrl)
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'ManagementEndpoint.ps1')
$managementEndpoint=Get-KermariaManagementEndpoint $ManagementUrl
if(-not $IsWindows){throw 'Windows server required'}
foreach($p in @($Bundle,$OwnerApproval,$ReleaseDirectory,$DataDirectory)){if(-not [IO.Path]::IsPathFullyQualified($p) -or $p.StartsWith('\\') -or $p -match '["\r\n]'){throw 'Explicit local paths required'}}
$packageLock=[IO.File]::Open($Bundle,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
$approvalLock=$null
try {
$approvalLock=[IO.File]::Open($OwnerApproval,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
if((Get-FileHash -LiteralPath $OwnerApproval).Hash -ine $OwnerApprovalSha256){throw 'Owner approval digest mismatch'}
$approval=Get-Content -LiteralPath $OwnerApproval -Raw|ConvertFrom-Json
if($approval.schema -cne 'kermaria-empty-install-approval-v1' -or $approval.scope -cne 'EMPTY_INSTALL_ONLY' -or $approval.target.Split('.')[0] -ine [Environment]::MachineName -or
 $approval.releaseDirectory -ine [IO.Path]::GetFullPath($ReleaseDirectory) -or $approval.dataDirectory -ine [IO.Path]::GetFullPath($DataDirectory) -or
 $approval.managementUrl -cne $managementEndpoint -or
 $approval.dataAdmissionAuthorized -ne $false -or [string]::IsNullOrWhiteSpace($approval.owner) -or [DateTimeOffset]$approval.expiresAtUtc -le [DateTimeOffset]::UtcNow -or
 (Get-FileHash -LiteralPath $Bundle).Hash -ine $approval.packageSha256){throw 'Explicit owner empty-install binding required; no data authorization inferred'}
& (Join-Path $PSScriptRoot 'Verify-ProductionBundle.ps1') -Bundle $Bundle -ExpectedCommit $ExpectedCommit -ExpectedSignerCertificateSha256 $ExpectedSignerCertificateSha256|Out-Null
if(Get-Service -Name KermariaVpnServerManagement -ErrorAction SilentlyContinue){throw 'Existing service must be handled by separately approved maintenance, not overwritten'}
if((Test-Path -LiteralPath $ReleaseDirectory) -or [IO.Path]::GetFullPath($DataDirectory).StartsWith([IO.Path]::GetFullPath($ReleaseDirectory)+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'Fresh release and separate preserved data directory required'}
if($Operation -eq 'Validate'){[pscustomobject]@{status='EMPTY_INSTALL_PREFLIGHT_ONLY';managementUrl=$managementEndpoint;dataAdmission=$false;networkObjects=@();servicesChanged=$false};return}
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
[pscustomobject]@{status='EMPTY_CONSOLE_SERVICE_REGISTERED_NOT_STARTED';managementUrl=$managementEndpoint;dataAdmission=$false;networkObjects=@();dataPreserved=$true;nativeVpnQualified=$false}

} finally {if($null -ne $approvalLock){$approvalLock.Dispose()};$packageLock.Dispose()}
