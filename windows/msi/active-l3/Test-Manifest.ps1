param([Parameter(Mandatory)][string]$Directory, [Parameter(Mandatory)][string]$ExpectedCommit, [switch]$RequireClean, [string]$SourceRoot)
$ErrorActionPreference = 'Stop'
$base = (Resolve-Path -LiteralPath $Directory).Path
$m = Get-Content -Raw -LiteralPath (Join-Path $base 'manifest.json') | ConvertFrom-Json
if ($m.source_commit -cne $ExpectedCommit -or $m.source_commit -notmatch '^[0-9a-f]{40}$') { throw 'Commit du manifeste inattendu.' }
if ($RequireClean -and ($m.tracked_source_dirty -or $m.source_worktree_dirty)) { throw 'Sources du manifeste non propres.' }
if ($m.files.Count -eq 0 -or $m.source_files.Count -eq 0) { throw 'Inventaire vide.' }
$msi = Join-Path $base $m.msi
if ((Get-FileHash -LiteralPath $msi -Algorithm SHA256).Hash -cne $m.msi_sha256) { throw 'Empreinte MSI incorrecte.' }
$sig = Get-AuthenticodeSignature -LiteralPath $msi
if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Thumbprint -cne $m.signer) { throw 'Signature MSI invalide.' }
$root = [IO.Path]::GetFullPath((Join-Path $base 'payload'))
foreach ($entry in $m.files) {
  $file = [IO.Path]::GetFullPath((Join-Path $root $entry.path))
  if (-not $file.StartsWith($root + [IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase) -or (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash -cne $entry.sha256) { throw 'Fichier du manifeste absent ou incorrect.' }
}
if ($SourceRoot) {
  $source = (Resolve-Path -LiteralPath $SourceRoot).Path
  foreach ($entry in $m.source_files) {
    $file = [IO.Path]::GetFullPath((Join-Path $source $entry.path))
    if (-not $file.StartsWith($source + [IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase) -or (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash -cne $entry.sha256) { throw 'Source du manifeste absente ou modifiée.' }
  }
}
if (@(Get-ChildItem $root -Recurse -File).Count -ne $m.files.Count) { throw 'Nombre de fichiers différent du manifeste.' }
"PASS: commit, MSI signé et $($m.files.Count) fichiers vérifiés ; source propre=$(-not $m.source_worktree_dirty)"
