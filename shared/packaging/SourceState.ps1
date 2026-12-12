# Build provenance: committed product inputs are mandatory. Unrelated user WIP
# stays in place and is fingerprinted, never stashed, reset or shipped.
function Get-KermariaSourceState {
    param([Parameter(Mandatory)][string]$RepositoryRoot,
          [Parameter(Mandatory)][string]$ExpectedCommit,
          [Parameter(Mandatory)][string[]]$SourcePaths,
          [switch]$AllowDetachedMainCommit)
    $head=(& git -C $RepositoryRoot rev-parse HEAD).Trim()
    if($LASTEXITCODE -ne 0 -or $head -cne $ExpectedCommit){throw 'SourceCommit mismatch.'}
    $branch=((& git -C $RepositoryRoot branch --show-current) -join '').Trim()
    if($LASTEXITCODE -ne 0){throw 'Cannot determine release branch.'}
    $detachedRecipe=$AllowDetachedMainCommit -and $branch -eq ''
    if($detachedRecipe){
        & git -C $RepositoryRoot merge-base --is-ancestor $head refs/heads/main
        if($LASTEXITCODE -ne 0){throw 'The detached LAB commit must be integrated into main.'}
        $branch='detached-main'
    }elseif($branch -cne 'main'){throw 'Release builds must use the official main branch.'}
    $product=@(& git -C $RepositoryRoot status --porcelain=v1 --untracked-files=all -- @SourcePaths)
    if($LASTEXITCODE -ne 0 -or $product.Count){throw 'Committed, clean product inputs required; unrelated WIP is preserved.'}
    $global=@(& git -C $RepositoryRoot -c core.quotepath=false status --porcelain=v1 --untracked-files=all)
    if($LASTEXITCODE -ne 0){throw 'Cannot inventory unrelated user WIP.'}
    if($detachedRecipe -and $global.Count){throw 'The detached LAB checkout must be clean.'}
    $snapshot=@($global|Sort-Object|ForEach-Object{
        $relative=$_.Substring(3)
        if($relative.StartsWith('"')){$relative=$relative|ConvertFrom-Json}
        if($relative.Contains(' -> ')){throw 'Finish or separately preserve unrelated renames before release build.'}
        $path=Join-Path $RepositoryRoot $relative
        [ordered]@{status=$_.Substring(0,2);path=$relative;sha256=if(Test-Path -LiteralPath $path -PathType Leaf){(Get-FileHash -LiteralPath $path).Hash}else{$null}}
    })
    $bytes=[Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $snapshot -Depth 5 -Compress))
    [pscustomobject]@{commit=$head;branch=$branch;productSourceClean=$true;worktreeDirty=($global.Count -gt 0);unrelatedWipFiles=$snapshot.Count;unrelatedWipSha256=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes))}
}

function Assert-KermariaSslLabBranch {
    param([Parameter(Mandatory)][string]$Branch)
    if($Branch -cne 'qualification/ssl-vpn-final'){throw 'SSL LAB build requires qualification/ssl-vpn-final.'}
}

# Independent qualification gate. The release function above remains main-only.
function Get-KermariaSslLabSourceState {
    param([Parameter(Mandatory)][string]$RepositoryRoot,
          [Parameter(Mandatory)][string]$ExpectedCommit,
          [Parameter(Mandatory)][string[]]$SourcePaths)
    $head=(& git -C $RepositoryRoot rev-parse HEAD).Trim()
    if($LASTEXITCODE -ne 0 -or $head -cne $ExpectedCommit){throw 'SourceCommit mismatch.'}
    $branch=(& git -C $RepositoryRoot branch --show-current).Trim()
    if($LASTEXITCODE -ne 0){throw 'Cannot determine SSL LAB branch.'}
    Assert-KermariaSslLabBranch -Branch $branch
    $product=@(& git -C $RepositoryRoot status --porcelain=v1 --untracked-files=all -- @SourcePaths)
    if($LASTEXITCODE -ne 0 -or $product.Count){throw 'Committed, clean product inputs required for SSL LAB.'}
    $trackedFlags=@(& git -C $RepositoryRoot -c core.quotepath=false ls-files -v -- @SourcePaths)
    if($LASTEXITCODE -ne 0 -or @($trackedFlags|Where-Object { $_.Length -lt 3 -or $_[0] -cne 'H' }).Count){
        throw 'SSL LAB refuses skip-worktree or assume-unchanged inputs.'
    }
    $tracked=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach($line in @(& git -C $RepositoryRoot -c core.quotepath=false ls-files -- @SourcePaths)) { if($line){[void]$tracked.Add($line.Replace('\','/'))} }
    if($LASTEXITCODE -ne 0){throw 'Cannot inventory tracked SSL LAB inputs.'}
    foreach($source in $SourcePaths){
        $candidate=Join-Path $RepositoryRoot $source
        if(-not (Test-Path -LiteralPath $candidate)){throw 'SSL LAB source path absent.'}
        $entry=Get-Item -LiteralPath $candidate -Force
        $items=@($entry); if($entry.PSIsContainer){$items+=@(Get-ChildItem -LiteralPath $candidate -Force -Recurse)}
        foreach($file in $items){
            if($file.FullName -match '[\\/](bin|obj|__pycache__)([\\/]|$)'){continue}
            if(($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'Redirected SSL LAB source refused.'}
            if(-not $file.PSIsContainer){
                $relative=[IO.Path]::GetRelativePath($RepositoryRoot,$file.FullName).Replace('\','/')
                if(-not $tracked.Contains($relative)){throw 'Untracked or ignored SSL LAB product input refused.'}
            }
        }
    }
    $global=@(& git -C $RepositoryRoot -c core.quotepath=false status --porcelain=v1 --untracked-files=all)
    if($LASTEXITCODE -ne 0){throw 'Cannot inventory unrelated user WIP.'}
    $snapshot=@($global|Sort-Object|ForEach-Object{
        $relative=$_.Substring(3)
        if($relative.StartsWith('"')){$relative=$relative|ConvertFrom-Json}
        if($relative.Contains(' -> ')){throw 'Finish or separately preserve unrelated renames before SSL LAB build.'}
        $path=Join-Path $RepositoryRoot $relative
        [ordered]@{status=$_.Substring(0,2);path=$relative;sha256=if(Test-Path -LiteralPath $path -PathType Leaf){(Get-FileHash -LiteralPath $path).Hash}else{$null}}
    })
    $bytes=[Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $snapshot -Depth 5 -Compress))
    [pscustomobject]@{commit=$head;branch=$branch;scope='LAB_ONLY_NOT_PUBLISHED';productSourceClean=$true;worktreeDirty=($global.Count -gt 0);unrelatedWipFiles=$snapshot.Count;unrelatedWipSha256=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes))}
}

function Assert-KermariaSslLabPath {
    param([Parameter(Mandatory)][string]$RepositoryRoot,[Parameter(Mandatory)][string]$Path,
          [Parameter(Mandatory)][ValidateSet('build','release')][string]$Kind,
          [ValidateSet('1.0.17','1.0.19')][string]$ProductVersion='1.0.17')
    $root=[IO.Path]::GetFullPath($RepositoryRoot).TrimEnd('\','/')
    $base=if($Kind -eq 'build'){Join-Path $root ".codex/builds/ssl-vpn-lab/$ProductVersion"}else{Join-Path $root "Releases/Client/$ProductVersion/LAB_ONLY"}
    $base=[IO.Path]::GetFullPath($base).TrimEnd('\','/')
    $actual=[IO.Path]::GetFullPath($Path).TrimEnd('\','/')
    if(-not $actual.StartsWith($base+[IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase)){throw 'SSL LAB output outside its dedicated directory.'}
    $current=[IO.DirectoryInfo]::new($actual)
    while($null -ne $current){if($current.Exists -and ($current.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Redirected SSL LAB output refused.'};$current=$current.Parent}
    if(Test-Path -LiteralPath $actual){throw 'SSL LAB output must be new.'}
    return $actual
}
