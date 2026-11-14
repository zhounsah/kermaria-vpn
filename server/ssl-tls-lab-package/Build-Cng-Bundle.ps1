param([Parameter(Mandatory)][string]$WorkDirectory,[Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{40}$')][string]$ExpectedCommit,[ValidatePattern('^[0-9]+\.[0-9]+\.[0-9]+$')][string]$Version='0.9.1')
$ErrorActionPreference='Stop'
$root=(Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$work=[IO.Path]::GetFullPath($WorkDirectory)
$parent=[IO.Path]::GetFullPath((Join-Path $root '../..'))
if([IO.Path]::GetDirectoryName($work) -ine $parent -or [IO.Path]::GetFileName($work) -notmatch '^g8-server-cng-[A-Za-z0-9-]+$'){throw 'Dedicated CNG work directory under project .codex required.'}
$commit=(& git -C $root rev-parse HEAD).Trim()
if($commit -cne $ExpectedCommit){throw 'HEAD differs from ExpectedCommit.'}
$source=Join-Path $root 'crates/kvp-server/src/bin/kvp-server-tls-windows.rs'
$sourceHash=(Get-FileHash $source).Hash
$dirty=@(& git -C $root status --porcelain --untracked-files=normal)
$trackedDirty=@(& git -C $root status --porcelain --untracked-files=no)
$stage=Join-Path $work 'bundle-stage'; $zip=Join-Path $work "Kermaria-VPN-Server-$Version-win-x64-LAB_ONLY.zip"
if((Test-Path $stage) -or (Test-Path $zip)){throw 'Fresh output required.'}
New-Item -ItemType Directory $stage | Out-Null
foreach($item in @(@('publish-api','api'),@('publish-crl','crl'),@('publish-host','host'))){
 $from=Join-Path $work $item[0]; $to=Join-Path $stage $item[1]
 if(!(Test-Path (Join-Path $from '*.exe'))){throw 'Missing publication.'}
 New-Item -ItemType Directory $to | Out-Null
 Get-ChildItem $from -File | Where-Object { $_.Extension -ne '.pdb' -and $_.Name -notin @('appsettings.Development.json','web.config') } | Copy-Item -Destination $to
}
New-Item -ItemType Directory (Join-Path $stage 'engine') | Out-Null
Copy-Item (Join-Path $work 'cargo/debug/kvp-server-tls-windows.exe') (Join-Path $stage 'engine/kvp-server-tls-windows.exe')
Copy-Item (Join-Path $PSScriptRoot 'CNG-CONTRACT.txt') (Join-Path $stage 'CNG-CONTRACT.txt')
New-Item -ItemType Directory (Join-Path $stage 'packaging')|Out-Null
foreach($script in @('Stage-LabServer.ps1','LabServices.ps1','Verify-Bundle.ps1')){Copy-Item (Join-Path $PSScriptRoot $script) (Join-Path $stage 'packaging')}
Copy-Item (Join-Path $root 'shared/packaging/LabPayloadTransaction.ps1') (Join-Path $stage 'packaging')
$dist=Join-Path $root 'server/web/dist'
$inputs=@(Get-ChildItem (Join-Path $root 'server/web/src') -Recurse -File)+@(Get-Item (Join-Path $root 'server/web/index.html'),(Join-Path $root 'server/web/package-lock.json'),(Join-Path $root 'server/web/vite.config.ts'))
if(!(Test-Path (Join-Path $dist 'index.html')) -or ($inputs | Measure-Object LastWriteTimeUtc -Maximum).Maximum -gt (Get-Item (Join-Path $dist 'index.html')).LastWriteTimeUtc){throw 'Web dist unavailable or stale.'}
Copy-Item $dist (Join-Path $stage 'api/wwwroot') -Recurse
$owned=@(Get-ChildItem $stage -Recurse -File | Where-Object { $_.Name -match '^(kvp-server-tls-windows|Kermaria\..*|CrlService)\.(exe|dll)$' -or $_.Extension -eq '.ps1' })
& (Join-Path $root 'server/control-api/prod-standby-package/Sign-Artifacts.ps1') -CertificatePath 'Cert:\CurrentUser\My\77931DA59EA5084AA8538C084B816C2CBFEEA034' -ArtifactPath @($owned.FullName) | Out-Null
$set=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase); foreach($f in $owned){[void]$set.Add($f.FullName)}
$files=@(Get-ChildItem $stage -Recurse -File | Sort-Object FullName | ForEach-Object {
 $p=[IO.Path]::GetRelativePath($stage,$_.FullName).Replace('\','/')
 if($p -match '(?i)(\.pfx$|\.p12$|(^|/)(policy\.(json|sig)|.*private.*|.*-key\..*|journal-key.*|kvp-port-change.*))'){throw "Forbidden file: $p"}
 [ordered]@{path=$p;bytes=$_.Length;sha256=(Get-FileHash $_.FullName).Hash;codeSigned=$set.Contains($_.FullName)}
})
$m=[ordered]@{schema='kermaria-server-cng-lab-bundle-v1';scope='LAB_ONLY';intendedEngineMode='LAB_ONLY';version=$Version;sourceCommit=$commit;sourceTrackedDirty=($trackedDirty.Count -gt 0);sourceWorktreeDirty=($dirty.Count -gt 0);sourceDirtyStatus=$dirty;engineSourceSha256=$sourceHash;target='Windows Server 2025 x64';optimized=$false;engineBuild='cargo dev profile';dotnetBuild='Release framework-dependent net10.0 win-x64';signerThumbprint='77931DA59EA5084AA8538C084B816C2CBFEEA034';archiveAuthenticode=$false;scmHostIncluded=$true;nativeLifecycleQualified=$false;dataRootPreservedByDefault=$true;notes=@('NO-GO; SCM source implemented, native registration/start not qualified','TLS 1.3 TCP; LocalMachine/My CNG SHA256 pin; no PKCS8 fallback','policy and monotonic journal required; configuration supplied externally','requires .NET 10 and ASP.NET Core runtime; services registered stopped by default');files=$files}
$m | ConvertTo-Json -Depth 8 | Set-Content (Join-Path $stage 'manifest.json') -Encoding utf8
Add-Type -AssemblyName System.IO.Compression.FileSystem
[IO.Compression.ZipFile]::CreateFromDirectory($stage,$zip)
[pscustomobject]@{zip=$zip;zipSha256=(Get-FileHash $zip).Hash;manifestSha256=(Get-FileHash (Join-Path $stage 'manifest.json')).Hash;files=$files.Count;sourceSha256=$sourceHash}
