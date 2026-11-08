[CmdletBinding()]
param([Parameter(Mandatory)][string]$PublishDirectory, [Parameter(Mandatory)][string]$RelayExe,
      [Parameter(Mandatory)][string]$OutputDirectory, [string]$CertificatePath, [switch]$CandidateRemoteSigning, [switch]$AllowDirtyCandidate)
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
if ((@(& git -C $root status --porcelain --untracked-files=no).Count -ne 0 -and -not $AllowDirtyCandidate) -or $LASTEXITCODE -ne 0) { throw 'Sources suivies modifiées.' }
$output = [IO.Path]::GetFullPath($OutputDirectory)
if ((Test-Path -LiteralPath $output) -or (Test-Path -LiteralPath ($output + '.zip'))) { throw 'Destination déjà présente.' }
$cert = if($CandidateRemoteSigning){[pscustomobject]@{Thumbprint='9D8998402356D0CA68ADFD4A3BF4738328B2E5F4'}}else{Get-Item -LiteralPath $CertificatePath -ErrorAction Stop}
$wrapper = Join-Path $PublishDirectory 'Kermaria.QuicServiceL3Active.exe'
foreach ($file in @($wrapper, (Join-Path $PublishDirectory 'Kermaria.QuicServiceL3Active.dll'), $RelayExe)) {
    if($CandidateRemoteSigning){continue}
    $sig = Get-AuthenticodeSignature -LiteralPath $file
    if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Thumbprint -ne $cert.Thumbprint) { throw "Signature non valide : $file" }
}
New-Item -ItemType Directory -Path $output | Out-Null
Get-ChildItem -LiteralPath $PublishDirectory -Force | Copy-Item -Destination $output -Recurse
Copy-Item -LiteralPath $RelayExe -Destination (Join-Path $output 'kvp-server-active.exe')
$scripts = @('Install.ps1','Uninstall.ps1','Admin.ps1')
foreach ($name in $scripts) { Copy-Item -LiteralPath (Join-Path $PSScriptRoot $name) -Destination $output }
if($CandidateRemoteSigning){
    $owned=@($scripts|ForEach-Object {Join-Path $output $_})+@((Join-Path $output 'Kermaria.QuicServiceL3Active.exe'),(Join-Path $output 'Kermaria.QuicServiceL3Active.dll'),(Join-Path $output 'kvp-server-active.exe'))
    & (Join-Path $root 'lab/v2-13/Invoke-CandidateSigning.ps1') -RootDirectory $output -ArtifactPath $owned|Out-Null
}else{& (Join-Path $root 'server/control-api/prod-standby-package/Sign-Artifacts.ps1') -CertificatePath $CertificatePath -ArtifactPath @($scripts | ForEach-Object { Join-Path $output $_ })|Out-Null}
[ordered]@{ schema=1; mode='ACTIVE_CANDIDATE'; source_commit=(& git -C $root rev-parse HEAD);
    signer_thumbprint=$cert.Thumbprint } | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $output 'source.json') -Encoding utf8
$files = @(Get-ChildItem -LiteralPath $output -Recurse -File | Sort-Object FullName | ForEach-Object {
    [pscustomobject]@{ Path = [IO.Path]::GetRelativePath($output,$_.FullName); SHA256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $_.FullName).Hash }
})
$files | ConvertTo-Json -Depth 4 | Set-Content -Encoding utf8 (Join-Path $output 'manifest.json')
Compress-Archive -LiteralPath $output -DestinationPath ($output + '.zip') -CompressionLevel Optimal -ErrorAction Stop
[pscustomobject]@{ zip=$output + '.zip'; zip_sha256=(Get-FileHash -LiteralPath ($output + '.zip') -Algorithm SHA256).Hash;
    manifest_sha256=(Get-FileHash -LiteralPath (Join-Path $output 'manifest.json') -Algorithm SHA256).Hash; files=$files.Count }
