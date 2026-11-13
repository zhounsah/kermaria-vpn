[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('Client','Controller')][string]$Role,
    [Parameter(Mandatory)][ScriptBlock]$ScriptBlock,
    [string]$EvidencePath
)
$ErrorActionPreference = 'Stop'
$project = 'C:\Users\zhounsah\Documents\Dev\Kermaria VPN'
$bridge = Join-Path $project '.codex\qualification\managed-adapters-chat-20261111\Invoke-KVP-LabGuest.ps1'
$result = & $bridge -Role $Role -ScriptBlock $ScriptBlock
if ($EvidencePath) {
    $full = [IO.Path]::GetFullPath($EvidencePath)
    if (!$full.StartsWith($project + '\', [StringComparison]::OrdinalIgnoreCase)) { throw 'EVIDENCE_OUTSIDE_PROJECT' }
    [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($full)) | Out-Null
    $result | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath $full -Encoding utf8
}
$result
