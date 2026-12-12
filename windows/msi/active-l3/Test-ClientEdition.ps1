param([Parameter(Mandatory)][string]$Directory, [Parameter(Mandatory)][string]$ExpectedVersion, [Parameter(Mandatory)][string]$ExpectedCommit, [switch]$OpenVpnCommunityCandidate)
$ErrorActionPreference='Stop'
$root=(Resolve-Path (Join-Path $PSScriptRoot '../../..')).Path
& (Join-Path $root 'shared/packaging/Test-LabEdition.ps1') -Directory $Directory -ExpectedEdition client -ExpectedVersion $ExpectedVersion -ExpectedCommit $ExpectedCommit
$m=Get-Content -LiteralPath (Join-Path $Directory 'edition-manifest.json') -Raw | ConvertFrom-Json
$expectedPackage = if ($OpenVpnCommunityCandidate) { "Kermaria-VPN-Client-$ExpectedVersion-win-x64-LAB-OPENVPN.msi" } else { "Kermaria-VPN-Client-$ExpectedVersion-win-x64-LAB_ONLY.msi" }
if ($m.package -cne $expectedPackage -or [bool]$m.openVpnCommunityCandidate -ne [bool]$OpenVpnCommunityCandidate -or $m.customNdisDriverIncluded -ne $false -or $m.profile -cne 'NotDistributed' -or @($m.prerequisites).Count -lt 1 -or $m.nativeMsiLifecycleQualified -ne $false -or $m.publicationPerformed -ne $false) { throw 'Contrat édition Client LAB non conforme.' }
$build=Get-Content -LiteralPath (Join-Path $Directory $m.buildManifest) -Raw | ConvertFrom-Json
if ($build.source_commit -cne $m.sourceCommit -or $build.source_worktree_dirty -ne $m.sourceDirty -or $build.product_version -cne $m.version -or $build.msi_sha256 -cne $m.packageSha256 -or @($build.source_files).Count -lt 1) { throw 'Provenance du build incohérente.' }
if ([bool]$build.openvpn_community_candidate -ne [bool]$OpenVpnCommunityCandidate) { throw 'Variante OpenVPN incohérente.' }
if ($OpenVpnCommunityCandidate) {
 $worker = Join-Path $Directory 'payload/service/kvp-openvpn-client-worker.exe'
 $entry = @($build.files | Where-Object { $_.path -ceq 'service/kvp-openvpn-client-worker.exe' })
 $sourcePaths = @($build.source_files | ForEach-Object { $_.path })
 $meta = $build.openvpn_worker
 if ($m.openVpnCommunityCandidate -isnot [bool] -or $m.openVpnCommunityCandidate -ne $true -or $build.openvpn_community_candidate -isnot [bool] -or $build.openvpn_community_candidate -ne $true -or
     $build.distribution -cne 'NOT_PUBLISHED' -or $build.lab_only -ne $true -or $meta.offline -ne $true -or $meta.locked -ne $true -or
     $meta.source -cne 'crates/kvp-openvpn' -or $meta.lock -cne 'crates/kvp-openvpn/Cargo.lock' -or $meta.target -cnotmatch '^x86_64-pc-windows-(gnu|msvc)$' -or $meta.profile -cne 'release' -or
     @($meta.features).Count -ne 1 -or $meta.features[0] -cne 'community-worker' -or $meta.payload -cne 'service/kvp-openvpn-client-worker.exe' -or $meta.unsigned_sha256 -cnotmatch '^[A-F0-9]{64}$' -or
     $sourcePaths -cnotcontains 'Directory.Build.props' -or $sourcePaths -cnotcontains 'crates/kvp-openvpn/Cargo.lock' -or $sourcePaths -cnotcontains 'crates/kvp-openvpn/src/bin/windows_community_client.rs' -or
     $entry.Count -ne 1 -or (Get-FileHash -LiteralPath $worker -Algorithm SHA256).Hash -cne $entry[0].sha256) { throw 'Provenance worker OpenVPN incohérente.' }
 $workerSignature = Get-AuthenticodeSignature -LiteralPath $worker
 if ($workerSignature.Status -ne 'Valid' -or $workerSignature.SignerCertificate.Thumbprint -cne $m.signerThumbprint) { throw 'Signature du worker OpenVPN invalide.' }
}
Write-Output 'PASS client edition and provenance'
