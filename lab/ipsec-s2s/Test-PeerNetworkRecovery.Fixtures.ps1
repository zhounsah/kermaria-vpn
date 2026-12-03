[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
$doc=Get-Content -LiteralPath (Join-Path $PSScriptRoot 'PeerNetworkRecovery-Procedure.md') -Raw
$blocks=[regex]::Matches($doc,'(?s)```powershell\r?\n(.*?)\r?\n```')
if($blocks.Count -ne 1){throw 'HOST_PREFLIGHT_BLOCK_MISSING'}
$code=$blocks[0].Groups[1].Value;$tokens=$null;$errors=$null
[void][System.Management.Automation.Language.Parser]::ParseInput($code,[ref]$tokens,[ref]$errors)
if($errors.Count){throw 'HOST_PREFLIGHT_SYNTAX'}
$peer=[guid]'decccc50-034d-4743-a326-43788b270638';$win=[guid]'85e509cf-fc64-42de-92bd-f7aa3da20516'
$a=[guid]'47f3c7aa-8ea8-4e5c-a656-5230075727b4';$b=[guid]'b164f540-dab9-4a69-b7e1-76713a07c5f4'
$script:fixturePeer=$peer;$script:fixtureWin=$win;$script:fixtureA=$a;$script:fixtureB=$b
$names=@{};$names[$peer]='KVP-IPSEC-S2S-LINUX';$names[$win]='KVP-IPSEC-S2S-WINDOWS';$names[$a]='KVP-IPSEC-S2S-CLIENT-A';$names[$b]='KVP-IPSEC-S2S-CLIENT-B'
$script:case='good'
function Get-VM { [CmdletBinding()]param([guid]$Id)
    if(-not $names.ContainsKey($Id)){throw 'FIXTURE_UNKNOWN_VM'}
    $name=$names[$Id];if($script:case -eq 'wrong-vm' -and $Id -eq $script:fixturePeer){$name='OTHER'}
    [pscustomobject]@{Id=$Id;Name=$name;State='Running'}
}
function Get-VMSwitch { [CmdletBinding()]param([string]$Name)
    $type=if($script:case -eq 'external' -and $Name -eq 'KVP-IPSEC-S2S-WAN'){'External'}else{'Private'}
    [pscustomobject]@{Id=$Name;SwitchType=$type}
}
function Get-VMNetworkAdapter { [CmdletBinding()]param([switch]$All,$VM)
    $fixtureAdapters=@(
        [pscustomobject]@{VMId=$script:fixturePeer;Name='Transport';SwitchName='KVP-IPSEC-S2S-WAN';SwitchId='KVP-IPSEC-S2S-WAN';MacAddress='020000000001'},
        [pscustomobject]@{VMId=$script:fixturePeer;Name='LAN';SwitchName='KVP-IPSEC-S2S-LAN-B';SwitchId='KVP-IPSEC-S2S-LAN-B';MacAddress='020000000002'},
        [pscustomobject]@{VMId=$script:fixtureWin;Name='WAN';SwitchId='KVP-IPSEC-S2S-WAN'},
        [pscustomobject]@{VMId=$script:fixtureWin;Name='LAN';SwitchId='KVP-IPSEC-S2S-LAN-A'},
        [pscustomobject]@{VMId=$script:fixtureA;Name='LAN';SwitchId='KVP-IPSEC-S2S-LAN-A'},
        [pscustomobject]@{VMId=$script:fixtureB;Name='LAN';SwitchId='KVP-IPSEC-S2S-LAN-B'}
    )
    if($script:case -eq 'extra-member'){$fixtureAdapters+=@([pscustomobject]@{VMId=[guid]::NewGuid();SwitchId='KVP-IPSEC-S2S-WAN'})}
    if($All){return $fixtureAdapters}
    return @($fixtureAdapters|Where-Object {$_.VMId -eq $VM.Id})
}
function Test-Path { [CmdletBinding()]param([string]$LiteralPath,[string]$PathType) return $script:case -ne 'missing-proof' }
function Get-Content { [CmdletBinding()]param([string]$LiteralPath,[switch]$Raw)
    $mac=if($script:case -eq 'changed-mac'){'020000000099'}else{'020000000001'}
    return (@{id=$script:fixturePeer.ToString();name='KVP-IPSEC-S2S-LINUX';nics=@(@{Name='Transport';SwitchName='KVP-IPSEC-S2S-WAN';MacAddress=$mac},@{Name='LAN';SwitchName='KVP-IPSEC-S2S-LAN-B';MacAddress='020000000002'})}|ConvertTo-Json -Depth 5)
}
$previous=$env:COMPUTERNAME
try {
    $env:COMPUTERNAME='KERMARIA-SRV-01'
    $script:case='good';$result=@(& ([scriptblock]::Create($code)))
    if($result.Count -ne 2 -or @($result|Where-Object {$_.role -eq 'Transport' -and $_.mac -eq '020000000001'}).Count -ne 1){throw 'VALID_FIXTURE_REJECTED'}
    foreach($case in @('wrong-vm','external','extra-member','missing-proof','changed-mac')){
        $script:case=$case;$rejected=$false
        try {& ([scriptblock]::Create($code))|Out-Null}catch{$rejected=$true}
        if(-not $rejected){throw ('UNSAFE_FIXTURE_ACCEPTED_'+$case)}
    }
    $env:COMPUTERNAME='OTHER';$script:case='good';$rejected=$false
    try {& ([scriptblock]::Create($code))|Out-Null}catch{$rejected=$true}
    if(-not $rejected){throw 'WRONG_HOST_ACCEPTED'}
} finally {$env:COMPUTERNAME=$previous}
if($doc -notmatch 'SSH.*\*\*BLOCKED\*\*' -and $doc -notmatch 'sudo -n.*\*\*BLOCKED\*\*'){throw 'ACCESS_BLOCK_NOT_DOCUMENTED'}
if($doc -notmatch 'sudo -n ip -4 addr add 10\.245\.30\.2/24 dev wan0' -or $doc -notmatch 'sudo -n ip -4 addr add 10\.245\.32\.1/24 dev lan0'){throw 'SCOPED_ADDRESS_COMMANDS_MISSING'}
if($doc -match '(?m)^\s*(?:sudo\s+-n\s+)?(?:ip\s+.*\bflush\b|netplan\s+apply|systemctl\s+|ip\s+route\s+add\s+default)'){throw 'UNEXPECTED_MUTATION_COMMAND'}
Write-Output 'PASS: synthetic Hyper-V preflight guards and procedure checks; no VM or network'
