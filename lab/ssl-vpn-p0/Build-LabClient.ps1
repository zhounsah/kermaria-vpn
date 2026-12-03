#requires -Version 7.2
param(
 [Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{40}$')][string]$SourceCommit,
 [Parameter(Mandatory)][string]$WixExe,
 [Parameter(Mandatory)][string]$SignTool,
 [Parameter(Mandatory)][string]$WintunDirectory,
 [Parameter(Mandatory)][string]$WireGuardSdkDirectory,
 [Parameter(Mandatory)][ValidatePattern('^[0-9A-Fa-f]{40}$')][string]$CertificateThumbprint,
 [ValidateSet('CurrentUser','LocalMachine')][string]$CertificateStore='CurrentUser',
 [ValidateSet('1.0.17','1.0.19')][string]$ProductVersion='1.0.17'
)
$ErrorActionPreference='Stop'
$root=(Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '../..')).Path
. (Join-Path $root 'shared/packaging/SourceState.ps1')
if ((& git -C $root rev-parse HEAD).Trim() -cne $SourceCommit -or (& git -C $root branch --show-current).Trim() -cne 'qualification/ssl-vpn-final') { throw 'SSL LAB source commit or branch mismatch.' }
$certificatePath='Cert:\'+$CertificateStore+'\My\'+$CertificateThumbprint.ToUpperInvariant()
. (Join-Path $root 'server/control-api/prod-standby-package/CodeSigningCertificate.ps1')
$certificate=Get-KermariaCodeSigningCertificate -CertificatePath $certificatePath
if ($certificate.Thumbprint -ine $CertificateThumbprint) { throw 'SSL LAB certificate thumbprint mismatch.' }
$id='run-'+[guid]::NewGuid().ToString('N')
$build=Assert-KermariaSslLabPath -RepositoryRoot $root -Path (Join-Path $root ".codex/builds/ssl-vpn-lab/$ProductVersion/$id-output") -Kind build -ProductVersion $ProductVersion
$artifacts=Assert-KermariaSslLabPath -RepositoryRoot $root -Path (Join-Path $root ".codex/builds/ssl-vpn-lab/$ProductVersion/$id-artifacts") -Kind build -ProductVersion $ProductVersion
$destination=Assert-KermariaSslLabPath -RepositoryRoot $root -Path (Join-Path $root "Releases/Client/$ProductVersion/LAB_ONLY/$id") -Kind release -ProductVersion $ProductVersion
$pending=Assert-KermariaSslLabPath -RepositoryRoot $root -Path ($destination+'.pending') -Kind release -ProductVersion $ProductVersion
$builder=Join-Path $root 'windows/msi/production-client/Build-ProductionCandidate.ps1'
& $builder -LabOnly -ProductVersion $ProductVersion -SourceCommit $SourceCommit -OutputDirectory $build -ArtifactsDirectory $artifacts `
 -WixExe $WixExe -SignTool $SignTool -WintunDirectory $WintunDirectory -WireGuardSdkDirectory $WireGuardSdkDirectory `
 -CertificatePath $certificatePath
$manifest=Get-Content -LiteralPath (Join-Path $build 'manifest.json') -Raw | ConvertFrom-Json
$edition=Get-Content -LiteralPath (Join-Path $build 'edition-manifest.json') -Raw | ConvertFrom-Json
if($manifest.scope -cne 'LAB_ONLY_NOT_PUBLISHED' -or $manifest.lab_only -ne $true -or $manifest.build_branch -cne 'qualification/ssl-vpn-final' -or
   $manifest.source_commit -cne $SourceCommit -or $manifest.product_source_clean -ne $true -or $edition.sourceDirty -ne $false -or
   $edition.sourceBranch -cne 'qualification/ssl-vpn-final' -or $edition.publicationPerformed -ne $false -or
   $manifest.signer -ine $CertificateThumbprint -or $edition.signerThumbprint -ine $CertificateThumbprint){throw 'SSL LAB provenance invalid.'}
function Assert-CurrentLabSource {
    $current=Get-KermariaSslLabSourceState -RepositoryRoot $root -ExpectedCommit $SourceCommit -SourcePaths ([string[]]@($manifest.product_source_paths))
    if($current.unrelatedWipSha256 -cne $manifest.unrelated_wip_sha256){throw 'SSL LAB unrelated work changed before publication.'}
}
Assert-CurrentLabSource
$name="Kermaria-VPN-Client-$ProductVersion-win-x64-LAB_ONLY.msi"
if($manifest.product_version -cne $ProductVersion -or $edition.version -cne $ProductVersion -or
   $manifest.msi -cne $name -or $edition.package -cne $name){throw 'SSL LAB version or package provenance mismatch.'}
$msi=Join-Path $build $name
if((Get-FileHash -LiteralPath $msi -Algorithm SHA256).Hash -cne $manifest.msi_sha256){throw 'SSL LAB MSI digest mismatch.'}
& $SignTool verify /pa /all $msi
if($LASTEXITCODE -ne 0){throw 'SSL LAB MSI signature verification failed.'}
if ((& git -C $root rev-parse HEAD).Trim() -cne $SourceCommit -or (& git -C $root branch --show-current).Trim() -cne 'qualification/ssl-vpn-final') { throw 'SSL LAB source changed before publication.' }
$null=Assert-KermariaSslLabPath -RepositoryRoot $root -Path $pending -Kind release -ProductVersion $ProductVersion
New-Item -ItemType Directory -Path $pending | Out-Null
foreach($file in @($name,'manifest.json','edition-manifest.json','build-manifest.json','payload-neutrality-audit.json',
    'payload-signed-neutrality-audit.json','maintenance-signed-neutrality-audit.json','msi-inspection.json')){
 Copy-Item -LiteralPath (Join-Path $build $file) -Destination (Join-Path $pending $file)
 if((Get-FileHash -LiteralPath (Join-Path $build $file)).Hash -cne (Get-FileHash -LiteralPath (Join-Path $pending $file)).Hash){throw 'SSL LAB copy mismatch.'}
}
& $SignTool verify /pa /all (Join-Path $pending $name)
if($LASTEXITCODE -ne 0){throw 'Copied SSL LAB MSI signature verification failed.'}
Assert-CurrentLabSource
$null=Assert-KermariaSslLabPath -RepositoryRoot $root -Path (Join-Path $pending '.path-check') -Kind release -ProductVersion $ProductVersion
$null=Assert-KermariaSslLabPath -RepositoryRoot $root -Path $destination -Kind release -ProductVersion $ProductVersion
Move-Item -LiteralPath $pending -Destination $destination
Write-Output $destination
