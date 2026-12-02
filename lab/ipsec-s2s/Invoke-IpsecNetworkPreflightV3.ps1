[CmdletBinding()]
param([Parameter(Mandatory)][ValidatePattern('^[A-Fa-f0-9]{64}$')][string]$ExpectedScriptSha256)
$ErrorActionPreference='Stop'
if($env:COMPUTERNAME -cne 'KERMARIA-SRV-01'){throw 'WRONG_HYPERV_HOST'}
$root='F:\KermariaVPN\VM\IPSEC-S2S-20261202';$script=Join-Path $root 'Observe-IpsecNetworkPreflightV3.ps1';$status=Join-Path $root 'network-preflight-v3-status.json'
if(Test-Path -LiteralPath $status){throw 'STATUS_EXISTS'}
try {
    if((Get-FileHash -LiteralPath $script).Hash -ine $ExpectedScriptSha256){throw 'SCRIPT_HASH_MISMATCH'}
    & $script
    @{state='complete';utc=[datetime]::UtcNow.ToString('o')}|ConvertTo-Json|Set-Content -LiteralPath $status -Encoding UTF8
} catch {
    @{state='failed';type=$_.Exception.GetType().Name;errorId=$_.FullyQualifiedErrorId;message=$_.Exception.Message;line=$_.InvocationInfo.ScriptLineNumber;utc=[datetime]::UtcNow.ToString('o')}|ConvertTo-Json|Set-Content -LiteralPath $status -Encoding UTF8
    exit 1
}
