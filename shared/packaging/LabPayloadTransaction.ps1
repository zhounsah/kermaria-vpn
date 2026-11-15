Set-StrictMode -Version Latest

# LAB_ONLY_NO_RUNTIME. The caller must provide exclusive, trusted access to all
# roots and stop users of the binaries. These path checks are not an OS lock.
function Assert-LabPath([string]$Path) {
    if (-not [IO.Path]::IsPathRooted($Path) -or $Path -match '^[A-Za-z]:[^\\]' -or $Path -match '^\\\\[?.]\\') { throw 'Absolute local path required.' }
    if ($Path.Substring(2) -match '[:*?"<>|]' -or $Path -match '(^|\\)\.{1,2}(\\|$)' -or $Path -match '[. ](\\|$)') { throw 'Unsafe absolute path.' }
    $full = [IO.Path]::GetFullPath($Path).TrimEnd('\\')
    if ($full -notmatch '^[A-Za-z]:\\.+') { throw 'A non-root local path is required.' }
    $cursor = $full
    while ($cursor) {
        $item = Get-Item -LiteralPath $cursor -Force -ErrorAction SilentlyContinue
        if ($null -ne $item) {
            if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Reparse point in path: $cursor" }
        }
        $parent = [IO.Directory]::GetParent($cursor)
        if ($null -eq $parent) { break }
        $cursor = $parent.FullName
    }
    return $full
}
function Test-LabOverlap([string]$A,[string]$B) {
    $a1 = $A.TrimEnd('\') + '\'; $b1 = $B.TrimEnd('\') + '\'
    return $a1.StartsWith($b1,[StringComparison]::OrdinalIgnoreCase) -or $b1.StartsWith($a1,[StringComparison]::OrdinalIgnoreCase)
}
function Assert-LabRoots([string]$InstallRoot,[string]$DataRoot,[string]$TransactionRoot) {
    $i=Assert-LabPath $InstallRoot; $d=Assert-LabPath $DataRoot; $t=Assert-LabPath $TransactionRoot
    if ((Test-LabOverlap $i $d) -or (Test-LabOverlap $i $t) -or (Test-LabOverlap $d $t)) { throw 'Roots overlap.' }
    if ([IO.Path]::GetPathRoot($i) -ine [IO.Path]::GetPathRoot($t)) { throw 'Transaction and install must share a volume.' }
    return @($i,$d,$t)
}
function Assert-LabTree([string]$Root) {
    Assert-LabPath $Root | Out-Null
    if (-not (Test-Path -LiteralPath $Root -PathType Container)) { throw 'Directory missing.' }
    $pending = [Collections.Generic.Stack[string]]::new(); $pending.Push($Root)
    while ($pending.Count) {
        $dir=$pending.Pop()
        foreach ($entry in Get-ChildItem -LiteralPath $dir -Force) {
            if ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Reparse point in tree.' }
            if ($entry.PSIsContainer) { $pending.Push($entry.FullName) }
        }
    }
}
function Get-LabManifestMap($ManifestFiles) {
    $map = [Collections.Generic.Dictionary[string,string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($file in $ManifestFiles) {
        $p=[string]$file.path; $hash=[string]$file.sha256
        if ($p -notmatch '^[A-Za-z0-9_][A-Za-z0-9._-]*(/[A-Za-z0-9_][A-Za-z0-9._-]*)*$' -or $p -match '(^|/)\.{1,2}(/|$)' -or $p -match '(^|/)[^/]*[. ](/|$)' -or $p -match '(?i)(^|/)(con|prn|aux|nul|com[1-9]|lpt[1-9])(\.|/|$)' -or $p -match '(?i)(\.(pfx|p12|key|keys|pem|pvk)$|(^|/)(id_rsa|id_ed25519)$)' -or $hash -notmatch '^[a-fA-F0-9]{64}$') { throw 'Unsafe manifest entry.' }
        if ($map.ContainsKey($p)) { throw 'Duplicate manifest entry.' }; $map.Add($p,$hash)
    }
    if ($map.Count -eq 0) { throw 'Empty manifest.' }; return ,$map
}
function Assert-LabPayload([string]$Root,$Map) {
    Assert-LabTree $Root
    $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($dir in Get-ChildItem -LiteralPath $Root -Directory -Force -Recurse) {
        $prefix=$dir.FullName.Substring($Root.Length+1).Replace('\','/') + '/'
        $listed=$false
        foreach ($entry in $Map.Keys) { if ($entry.StartsWith($prefix,[StringComparison]::OrdinalIgnoreCase)) { $listed=$true; break } }
        if (-not $listed) { throw 'Unlisted payload directory.' }
    }
    foreach ($f in Get-ChildItem -LiteralPath $Root -File -Force -Recurse) {
        $rel=$f.FullName.Substring($Root.Length+1).Replace('\','/')
        if (-not $Map.ContainsKey($rel) -or -not $seen.Add($rel)) { throw 'Unlisted or duplicate payload file.' }
        if ((Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash -ine $Map[$rel]) { throw 'Payload hash mismatch.' }
    }
    if ($seen.Count -ne $Map.Count) { throw 'Manifest file missing.' }
}
function Write-LabState([string]$Tx,[string]$State,[string]$InstallRoot,[bool]$HadPrevious) {
    # This journal describes binaries only; it contains no DataRoot or policy.
    $json=[ordered]@{schema='lab-binary-transaction-v1';scope='LAB_ONLY_NO_RUNTIME';state=$State;installRoot=$InstallRoot;hadPrevious=$HadPrevious}|ConvertTo-Json
    $tmp=Join-Path $Tx 'state.next.json'; $dst=Join-Path $Tx 'state.json'
    Assert-LabPath $tmp | Out-Null; Assert-LabPath $dst | Out-Null
    [IO.File]::WriteAllText($tmp,$json,[Text.UTF8Encoding]::new($false))
    if (Test-Path -LiteralPath $dst) {
        $old=Join-Path $Tx ('state-old-' + [guid]::NewGuid().ToString('N') + '.json')
        Assert-LabPath $old | Out-Null; [IO.File]::Replace($tmp,$dst,$old)
    } else { [IO.File]::Move($tmp,$dst) }
}
function Invoke-LabPayloadDeploy {
    [CmdletBinding()] param(
        [Parameter(Mandatory)]$ManifestFiles,[Parameter(Mandatory)][string]$PackageRoot,
        [Parameter(Mandatory)][string]$InstallRoot,[Parameter(Mandatory)][string]$DataRoot,
        [Parameter(Mandatory)][string]$TransactionRoot,
        [ValidateSet('None','BeforeRename','AfterRename')][string]$InjectFailure='None',
        [Parameter(Mandatory)][ValidateSet('LAB_ONLY_NO_RUNTIME')][string]$Scope
    )
    $ErrorActionPreference='Stop'
    $roots=Assert-LabRoots $InstallRoot $DataRoot $TransactionRoot; $i=$roots[0]; $d=$roots[1]; $t=$roots[2]
    $p=Assert-LabPath $PackageRoot
    foreach ($root in $roots) { if (Test-LabOverlap $p $root) { throw 'Package overlaps a target root.' } }
    $map=Get-LabManifestMap $ManifestFiles; Assert-LabPayload $p $map
    if (-not (Test-Path -LiteralPath ([IO.Directory]::GetParent($i).FullName) -PathType Container)) { throw 'Install parent missing.' }
    if (Test-Path -LiteralPath $i) { Assert-LabTree $i }
    if (Test-Path -LiteralPath $t) { Assert-LabTree $t } else { New-Item -ItemType Directory -Path $t | Out-Null }
    $tx=Join-Path $t ([guid]::NewGuid().ToString('N')); Assert-LabPath $tx | Out-Null
    New-Item -ItemType Directory -Path $tx | Out-Null
    $stage=Join-Path $tx 'stage'; $backup=Join-Path $tx 'previous'; $had=Test-Path -LiteralPath $i
    New-Item -ItemType Directory -Path $stage | Out-Null
    $manifestPath=Join-Path $tx 'manifest.json'; Assert-LabPath $manifestPath | Out-Null
    $manifestCopy=@(foreach ($rel in $map.Keys) { [ordered]@{path=$rel;sha256=$map[$rel]} })
    [IO.File]::WriteAllText($manifestPath,(ConvertTo-Json -InputObject $manifestCopy -Depth 4),[Text.UTF8Encoding]::new($false))
    Write-LabState $tx 'staging' $i $had
    foreach ($rel in $map.Keys) {
        $src=Join-Path $p $rel; $dst=Join-Path $stage $rel
        Assert-LabPath $src | Out-Null; Assert-LabPath $dst | Out-Null
        $parent=[IO.Directory]::GetParent($dst).FullName
        if (-not (Test-Path -LiteralPath $parent)) { New-Item -ItemType Directory -Path $parent -Force | Out-Null }
        [IO.File]::Copy($src,$dst,$false)
    }
    Assert-LabPayload $stage $map
    Write-LabState $tx 'prepared' $i $had
    try {
        if ($InjectFailure -eq 'BeforeRename') { throw 'Injected before rename.' }
        Assert-LabPath $i | Out-Null; Assert-LabPath $backup | Out-Null; Assert-LabPath $stage | Out-Null
        if ($had) { [IO.Directory]::Move($i,$backup) }
        Write-LabState $tx 'previous-moved' $i $had
        [IO.Directory]::Move($stage,$i)
        if ($InjectFailure -eq 'AfterRename') { throw 'Injected after rename.' }
        Write-LabState $tx 'committed' $i $had
        return $tx
    } catch {
        # Preserve the failed candidate for inspection; never delete binaries.
        if ((Test-Path -LiteralPath $i) -and (-not $had -or (Test-Path -LiteralPath $backup))) {
            Assert-LabPath $i | Out-Null; $failed=Join-Path $tx 'failed'; Assert-LabPath $failed | Out-Null
            [IO.Directory]::Move($i,$failed)
        }
        if (Test-Path -LiteralPath $backup) { Assert-LabPath $backup | Out-Null; Assert-LabPath $i | Out-Null; [IO.Directory]::Move($backup,$i) }
        Write-LabState $tx 'rolled-back' $i $had
        throw
    }
}
function Invoke-LabPayloadRollback {
    [CmdletBinding()] param([Parameter(Mandatory)][string]$InstallRoot,[Parameter(Mandatory)][string]$DataRoot,[Parameter(Mandatory)][string]$TransactionRoot,[Parameter(Mandatory)][string]$TransactionId,[Parameter(Mandatory)][ValidateSet('LAB_ONLY_NO_RUNTIME')][string]$Scope)
    $ErrorActionPreference='Stop'; $roots=Assert-LabRoots $InstallRoot $DataRoot $TransactionRoot; $i=$roots[0]; $t=$roots[2]
    if ($TransactionId -cnotmatch '^[a-f0-9]{32}$') { throw 'Invalid transaction id.' }
    $tx=Join-Path $t $TransactionId; Assert-LabTree $tx
    $state=Get-Content -LiteralPath (Join-Path $tx 'state.json') -Raw | ConvertFrom-Json
    if ($state.schema -cne 'lab-binary-transaction-v1' -or $state.scope -cne 'LAB_ONLY_NO_RUNTIME' -or $state.installRoot -ine $i -or $state.state -notin @('prepared','previous-moved','committed')) { throw 'Transaction cannot be recovered.' }
    $previous=Join-Path $tx 'previous'; $stage=Join-Path $tx 'stage'; $retired=Join-Path $tx 'retired'
    if (Test-Path -LiteralPath $retired) { throw 'Recovery already started; manual inspection required.' }
    # Before first rename there is nothing to restore. Other combinations must
    # have an unambiguous previous image when one existed.
    if ($state.hadPrevious -and -not (Test-Path -LiteralPath $previous)) {
        if ($state.state -eq 'prepared' -and (Test-Path -LiteralPath $stage) -and (Test-Path -LiteralPath $i)) { Write-LabState $tx 'rolled-back' $i $true; return }
        throw 'Previous binaries missing; manual inspection required.'
    }
    if (Test-Path -LiteralPath $i) {
        if (Test-Path -LiteralPath $stage) { throw 'Ambiguous active and staged binaries; manual inspection required.' }
        $manifestPath=Join-Path $tx 'manifest.json'; Assert-LabPath $manifestPath | Out-Null
        $map=Get-LabManifestMap @(Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json)
        Assert-LabPayload $i $map
        Assert-LabPath $retired | Out-Null; [IO.Directory]::Move($i,$retired)
    }
    if ($state.hadPrevious) { Assert-LabPath $previous | Out-Null; Assert-LabPath $i | Out-Null; [IO.Directory]::Move($previous,$i) }
    Write-LabState $tx 'rolled-back' $i ([bool]$state.hadPrevious)
}
function Invoke-LabPayloadRetire {
    [CmdletBinding()] param([Parameter(Mandatory)][string]$InstallRoot,[Parameter(Mandatory)][string]$DataRoot,[Parameter(Mandatory)][string]$TransactionRoot,[Parameter(Mandatory)][ValidateSet('LAB_ONLY_NO_RUNTIME')][string]$Scope)
    $ErrorActionPreference='Stop'; $roots=Assert-LabRoots $InstallRoot $DataRoot $TransactionRoot; $i=$roots[0]; $t=$roots[2]
    Assert-LabTree $i
    if (Test-Path -LiteralPath $t) { Assert-LabTree $t } else { New-Item -ItemType Directory -Path $t | Out-Null }
    $tx=Join-Path $t ([guid]::NewGuid().ToString('N')); Assert-LabPath $tx | Out-Null; New-Item -ItemType Directory -Path $tx | Out-Null
    Write-LabState $tx 'retiring' $i $true
    $retired=Join-Path $tx 'previous'; Assert-LabPath $retired | Out-Null; Assert-LabPath $i | Out-Null
    [IO.Directory]::Move($i,$retired)
    Write-LabState $tx 'retired' $i $true
    return $tx
}
