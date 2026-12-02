[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$AllowListHash,
    [switch]$Execute,
    [int]$MaximumDirectories = 10000
)
$ErrorActionPreference = 'Stop'
$ReportRoot = $PSScriptRoot
$RepoRoot = [IO.Path]::GetFullPath((Resolve-Path -LiteralPath (Join-Path $ReportRoot '..\..\..')).ProviderPath).TrimEnd('\')
$ListPath = Join-Path $ReportRoot 'allowlist.json'
if ((Get-FileHash -LiteralPath $ListPath -Algorithm SHA256).Hash -ne $AllowListHash) { throw 'Allowlist hash mismatch' }
$Plan = Get-Content -LiteralPath $ListPath -Raw | ConvertFrom-Json
if ([IO.Path]::GetFullPath($Plan.root).TrimEnd('\') -ne $RepoRoot) { throw 'Unexpected repository root' }
$RootPrefix = $RepoRoot + '\'
$Journal = Join-Path $ReportRoot 'deletions.jsonl'
$Completed = @{}
if (Test-Path -LiteralPath $Journal) {
    foreach($line in Get-Content -LiteralPath $Journal) {
        $event = $line | ConvertFrom-Json
        if ($event.status -eq 'deleted' -and $event.allowlist_sha256 -eq $AllowListHash) { $Completed[$event.path] = $true }
    }
}
$Tracked = @(git -C $RepoRoot ls-files)
if ($LASTEXITCODE -ne 0) { throw 'Cannot read tracked paths' }
$BaselineRaw = (Get-Content -LiteralPath (Join-Path $ReportRoot 'baseline.json') -Raw | ConvertFrom-Json).utc
$BaselineUtc = if ($BaselineRaw -is [DateTime]) {
    $BaselineRaw.ToUniversalTime()
} elseif ($BaselineRaw -is [DateTimeOffset]) {
    $BaselineRaw.UtcDateTime
} else {
    [DateTimeOffset]::Parse([string]$BaselineRaw, [Globalization.CultureInfo]::InvariantCulture).UtcDateTime
}
$StartingFree = ([IO.DriveInfo]::new('C:\')).AvailableFreeSpace
$Deleted = 0
$DeletedLogical = [long]0
$Validated = 0
$Processes = @(Get-CimInstance Win32_Process | Where-Object { $_.ProcessId -ne $PID })
foreach ($Candidate in $Plan.candidates) {
    if ($Completed.ContainsKey($Candidate.absolute)) { continue }
    if ($Deleted -ge $MaximumDirectories) { break }
    $TargetPath = [IO.Path]::GetFullPath([string]$Candidate.absolute).TrimEnd('\')
    if (-not $TargetPath.StartsWith($RootPrefix, [StringComparison]::OrdinalIgnoreCase)) { throw "Out-of-root target: $TargetPath" }
    if ($TargetPath -ne [IO.Path]::GetFullPath((Join-Path $RepoRoot $Candidate.relative))) { throw 'Relative/absolute mismatch' }
    foreach($Protected in $Plan.protected) {
        $ProtectedPath = [IO.Path]::GetFullPath((Join-Path $RepoRoot $Protected)).TrimEnd('\')
        if ($TargetPath -eq $ProtectedPath -or $TargetPath.StartsWith($ProtectedPath+'\',[StringComparison]::OrdinalIgnoreCase) -or $ProtectedPath.StartsWith($TargetPath+'\',[StringComparison]::OrdinalIgnoreCase)) { throw "Protected target: $TargetPath" }
    }
    $Relative = ([string]$Candidate.relative).Replace('\','/')
    foreach ($TrackedPath in $Tracked) {
        if ($TrackedPath -eq $Relative -or $TrackedPath.StartsWith($Relative+'/',[StringComparison]::OrdinalIgnoreCase)) { throw "Tracked content: $TargetPath" }
    }
    if (-not (Test-Path -LiteralPath $TargetPath -PathType Container)) { throw "Missing unjournaled target: $TargetPath" }
    $Resolved = [IO.Path]::GetFullPath((Resolve-Path -LiteralPath $TargetPath).ProviderPath).TrimEnd('\')
    if ($Resolved -ne $TargetPath) { throw 'Resolved target mismatch' }
    foreach ($Process in $Processes) {
        if (($Process.ExecutablePath -and ([string]$Process.ExecutablePath).StartsWith($TargetPath+'\',[StringComparison]::OrdinalIgnoreCase)) -or ($Process.CommandLine -and ([string]$Process.CommandLine).IndexOf($TargetPath,[StringComparison]::OrdinalIgnoreCase) -ge 0)) { throw "Active process $($Process.ProcessId) references $TargetPath" }
    }
    $Stack = [Collections.Generic.Stack[string]]::new()
    $Stack.Push($TargetPath)
    $ActualBytes = [long]0
    $ActualFiles = [long]0
    while ($Stack.Count -gt 0) {
        $CurrentPath = $Stack.Pop()
        $CurrentItem = Get-Item -LiteralPath $CurrentPath -Force
        if ($CurrentItem.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Reparse point: $CurrentPath" }
        foreach($Child in Get-ChildItem -LiteralPath $CurrentPath -Force) {
            if ($Child.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Reparse point: $($Child.FullName)" }
            if ($Child.PSIsContainer) { $Stack.Push($Child.FullName) }
            else {
                if ($Child.LastWriteTimeUtc -gt $BaselineUtc) { throw "File changed after inventory: $($Child.FullName)" }
                $ActualFiles++
                $ActualBytes += $Child.Length
            }
        }
    }
    if ($ActualFiles -ne $Candidate.files -or $ActualBytes -ne $Candidate.bytes) { throw "Inventory changed: $TargetPath" }
    $Validated++
    if (-not $Execute) { continue }
    $BeforeFree = ([IO.DriveInfo]::new('C:\')).AvailableFreeSpace
    $Started = [DateTime]::UtcNow.ToString('o')
    Remove-Item -LiteralPath $TargetPath -Recurse -Force -ErrorAction Stop
    if (Test-Path -LiteralPath $TargetPath) { throw "Deletion incomplete: $TargetPath" }
    $AfterFree = ([IO.DriveInfo]::new('C:\')).AvailableFreeSpace
    [ordered]@{utc=$Started;status='deleted';path=$TargetPath;allowlist_sha256=$AllowListHash;files=$ActualFiles;logical_bytes=$ActualBytes;free_before=$BeforeFree;free_after=$AfterFree} | ConvertTo-Json -Compress | Add-Content -LiteralPath $Journal -Encoding utf8
    $Deleted++
    $DeletedLogical += $ActualBytes
    if ($Deleted % 20 -eq 0) { Write-Output "Deleted $Deleted directories; logical bytes $DeletedLogical" }
}
$EndingFree = ([IO.DriveInfo]::new('C:\')).AvailableFreeSpace
[ordered]@{execute=[bool]$Execute;validated=$Validated;deleted=$Deleted;deleted_logical_bytes=$DeletedLogical;free_before=$StartingFree;free_after=$EndingFree;net_free_gain=$EndingFree-$StartingFree;allowlist_sha256=$AllowListHash} | ConvertTo-Json -Compress
