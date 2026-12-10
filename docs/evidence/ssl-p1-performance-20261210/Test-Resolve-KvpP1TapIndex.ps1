[CmdletBinding()]
param([string]$Copy)
$ErrorActionPreference='Stop'
if(-not $Copy){$Copy=Join-Path $PSScriptRoot 'Measure-SslNpcapBoundary-P1-Lab.ps1'}
$errors=$null
$ast=[System.Management.Automation.Language.Parser]::ParseFile($Copy,[ref]$null,[ref]$errors)
if($errors.Count){$errors;exit 1}
$nodes=@($ast.FindAll({
 param($node)
 $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
     $node.Name -ceq 'Resolve-KvpP1TapIndex'
},$true))
if($nodes.Count -ne 1){throw 'One exact resolver definition was expected'}
. ([scriptblock]::Create($nodes[0].Extent.Text))

function New-Adapter([int]$Index=41,[string]$Guid='{EFEAD781-CAED-4B77-BF0C-59BB386B3CE4}',
    [string]$Mac='00-FF-EF-EA-D7-81',[string]$Status='Up'){
    [pscustomobject]@{InterfaceGuid=$Guid;ifIndex=$Index;MacAddress=$Mac;Status=$Status}
}
function New-Address([int]$Index=41,[string]$Address='10.193.72.101',[string]$State='Preferred'){
    [pscustomobject]@{IPAddress=$Address;InterfaceIndex=$Index;AddressState=$State}
}
function New-Snapshot($Adapters,$Addresses){
    [pscustomobject]@{Adapters=@($Adapters);Addresses=@($Addresses)}
}
function Assert-TapCase([string]$Case,$First,$Second,[string]$ErrorCode='', [int]$Index=41){
    $state=@{Adapter=0;Address=0}
    $readAdapters={
        $state.Adapter++
        if($state.Adapter -eq 1){$First.Adapters}else{$Second.Adapters}
    }.GetNewClosure()
    $readIpv4={
        param([int]$Requested)
        $state.Address++
        if($state.Address -eq 1){$First.Addresses}else{$Second.Addresses}
    }.GetNewClosure()
    $actualError=$null
    try{$result=Resolve-KvpP1TapIndex -ReadAdapters $readAdapters -ReadIpv4 $readIpv4}
    catch{$actualError=$_.Exception.Message}
    if($ErrorCode){
        if($actualError -cne $ErrorCode){throw "$Case expected $ErrorCode, observed $actualError"}
    }elseif($actualError -or $result -ne $Index -or $state.Adapter -ne 2 -or $state.Address -ne 2){
        throw "$Case failed: $actualError / $result"
    }
    [pscustomobject]@{Case=$Case;Expected=if($ErrorCode){$ErrorCode}else{$Index};Passed=$true;
        AdapterReads=$state.Adapter;AddressReads=$state.Address}
}
$good=New-Snapshot (New-Adapter) (New-Address)
$rows=@(
    Assert-TapCase 'Stable renumbered TAP' $good $good
    Assert-TapCase 'NIC absent' (New-Snapshot @() @()) $good 'p1_tap_absent'
    Assert-TapCase 'Malformed GUID' (New-Snapshot (New-Adapter -Guid 'invalid-json-guid') (New-Address)) $good 'p1_tap_absent'
    Assert-TapCase 'Duplicate GUID' (New-Snapshot @((New-Adapter),(New-Adapter -Index 42)) (New-Address)) $good 'p1_tap_ambiguous'
    Assert-TapCase 'Duplicate MAC on another GUID' (New-Snapshot @((New-Adapter),(New-Adapter -Index 42 -Guid '4a9e7ea1-46ae-4a56-a753-f9e59c3e70a0')) (New-Address)) $good 'p1_tap_ambiguous'
    Assert-TapCase 'MAC changed' (New-Snapshot (New-Adapter -Mac '00-FF-EF-EA-D7-82') (New-Address)) $good 'p1_tap_identity_changed'
    Assert-TapCase 'Link disconnected' (New-Snapshot (New-Adapter -Status 'Disconnected') (New-Address)) $good 'p1_tap_unavailable'
    Assert-TapCase 'IPv4 changed' (New-Snapshot (New-Adapter) (New-Address -Address '10.193.72.102')) $good 'p1_tap_ipv4_not_confirmed'
    Assert-TapCase 'IPv4 not preferred' (New-Snapshot (New-Adapter) (New-Address -State 'Tentative')) $good 'p1_tap_ipv4_not_confirmed'
    Assert-TapCase 'Address reported on a different index' (New-Snapshot (New-Adapter) (New-Address -Index 42)) $good 'p1_tap_ipv4_not_confirmed'
    Assert-TapCase 'Index changed during preflight' $good (New-Snapshot (New-Adapter -Index 42) (New-Address -Index 42)) 'p1_tap_changed_during_preflight'
    Assert-TapCase 'IPv4 lost during preflight' $good (New-Snapshot (New-Adapter) @()) 'p1_tap_ipv4_not_confirmed'
)
[ordered]@{At=(Get-Date).ToString('o');Runtime=$PSVersionTable.PSVersion.ToString();CopySHA256=(Get-FileHash -LiteralPath $Copy).Hash;
    Fixture=$MyInvocation.MyCommand.Path;FixtureSHA256=(Get-FileHash -LiteralPath $MyInvocation.MyCommand.Path).Hash;
    Passed=$rows.Count;Cases=$rows;RealAdaptersRead=$false;RemoteExecuted=$false}|ConvertTo-Json -Depth 7
