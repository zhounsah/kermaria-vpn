# Build provenance: committed product inputs are mandatory. Unrelated user WIP
# stays in place and is fingerprinted, never stashed, reset or shipped.
function Get-KermariaSourceState {
    param([Parameter(Mandatory)][string]$RepositoryRoot,
          [Parameter(Mandatory)][string]$ExpectedCommit,
          [Parameter(Mandatory)][string[]]$SourcePaths)
    $head=(& git -C $RepositoryRoot rev-parse HEAD).Trim()
    if($LASTEXITCODE -ne 0 -or $head -cne $ExpectedCommit){throw 'SourceCommit mismatch.'}
    $branch=(& git -C $RepositoryRoot branch --show-current).Trim()
    if($LASTEXITCODE -ne 0 -or $branch -cne 'main'){throw 'Release builds must use the official main branch.'}
    $product=@(& git -C $RepositoryRoot status --porcelain=v1 --untracked-files=all -- @SourcePaths)
    if($LASTEXITCODE -ne 0 -or $product.Count){throw 'Committed, clean product inputs required; unrelated WIP is preserved.'}
    $global=@(& git -C $RepositoryRoot -c core.quotepath=false status --porcelain=v1 --untracked-files=all)
    if($LASTEXITCODE -ne 0){throw 'Cannot inventory unrelated user WIP.'}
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
