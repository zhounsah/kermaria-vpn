param([Parameter(Mandatory)][string]$Directory, [Parameter(Mandatory)][string]$ExpectedVersion, [Parameter(Mandatory)][string]$ExpectedCommit)
$ErrorActionPreference='Stop'
$root=(Resolve-Path (Join-Path $PSScriptRoot '../../..')).Path
& (Join-Path $root 'shared/packaging/Test-LabEdition.ps1') -Directory $Directory -ExpectedEdition client -ExpectedVersion $ExpectedVersion -ExpectedCommit $ExpectedCommit
$m=Get-Content -LiteralPath (Join-Path $Directory 'edition-manifest.json') -Raw | ConvertFrom-Json
if ($m.package -cne "Kermaria-VPN-Client-$ExpectedVersion-win-x64-LAB_ONLY.msi" -or $m.customNdisDriverIncluded -ne $false -or $m.profile -cne 'NotDistributed' -or @($m.prerequisites).Count -lt 1 -or $m.nativeMsiLifecycleQualified -ne $false -or $m.publicationPerformed -ne $false) { throw 'Contrat édition Client LAB non conforme.' }
$build=Get-Content -LiteralPath (Join-Path $Directory $m.buildManifest) -Raw | ConvertFrom-Json
if ($build.source_commit -cne $m.sourceCommit -or $build.source_worktree_dirty -ne $m.sourceDirty -or $build.product_version -cne $m.version -or $build.msi_sha256 -cne $m.packageSha256 -or @($build.source_files).Count -lt 1) { throw 'Provenance du build incohérente.' }
Write-Output 'PASS client edition and provenance'
