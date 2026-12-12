$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$path = Join-Path $PSScriptRoot 'Invoke-WireGuardNativeRecipe.ps1'
$errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($path,[ref]$null,[ref]$errors)
if ($errors.Count) { throw 'recipe syntax' }
$source = [IO.File]::ReadAllText($path)
$mock = @{
    'Read-Rras' = 'function Read-Rras { return ''stopped'' }'
    'Read-HostIdentity' = 'function Read-HostIdentity { return (''A'' * 64) }'
    'Read-HostState' = 'function Read-HostState([string]$Name) { return ($global:fixturePhase -ne ''Active'') }'
    'Read-Ledger' = 'function Read-Ledger([string]$PhaseName,[string]$LeaseHash,[string]$PeerHash,[string]$AdapterGuid,[string]$Local,[string]$Peer,[uint64]$Luid) { if ($PhaseName -eq ''Active'' -and ($PeerHash -ne (''B''*64) -or $Luid -ne 11)) { throw ''fixture ledger mismatch'' }; $state = switch ($PhaseName) { ''Baseline'' { ''idle'' } ''Active'' { ''active'' } ''Closed'' { ''closed'' } }; return [pscustomobject]@{ State=$state; LeaseIdSha256=(''C''*64) } }'
    'Write-Receipt' = 'function Write-Receipt($Value) { $global:fixtureResult = $Value }'
    'Read-ReceiptBytes' = 'function Read-ReceiptBytes([string]$Path) { return ,([Text.Encoding]::UTF8.GetBytes(($global:fixtureReceipts[$Path] | ConvertTo-Json -Depth 8))) }'
}
$functions = @($ast.FindAll({ param($x) $x -is [Management.Automation.Language.FunctionDefinitionAst] },$true) |
    Where-Object { $mock.ContainsKey($_.Name) } | Sort-Object { $_.Extent.StartOffset } -Descending)
if ($functions.Count -ne $mock.Count) { throw 'mock target missing' }
foreach ($fn in $functions) { $source = $source.Remove($fn.Extent.StartOffset,$fn.Extent.EndOffset-$fn.Extent.StartOffset).Insert($fn.Extent.StartOffset,$mock[$fn.Name]) }
$source = $source.Replace('Add-Type -LiteralPath (Join-Path $PSScriptRoot ''WireGuardRecipeNative.cs'')', '$null = 1')
$source = $source.Replace('[WireGuardRecipeNative]::Read($LibraryPath,$LibrarySha256,$Adapter.Name,[uint32]$Adapter.ifIndex,$PeerAddress)', '(Invoke-FixturePeer)')
$source = $source.Replace('Start-Sleep -Seconds $SampleSeconds','$null = 1').Replace('exit 0','return').Replace('exit 1','throw ''fixture phase failed''')
Add-Type -LiteralPath (Join-Path $PSScriptRoot 'WireGuardRecipeNative.cs')
$fixtureScript = [scriptblock]::Create($source)
function Invoke-FixturePeer {
    if ($global:fixtureObservationCode -ceq 'native_missing') {
        return [WireGuardRecipeNative]::Read($global:fixtureMissingPath,('A'*64),'unused',42,[byte[]](10,42,0,2))
    }
    if ($global:fixtureObservationCode) { throw [WireGuardRecipeNative+ObservationException]::new($global:fixtureObservationCode) }
    $global:fixtureReads++
    $value = if ($global:fixtureNoTraffic) { 1 } else { $global:fixtureReads }
    $hash = if ($global:fixturePeerChanged -and ($global:fixtureReads % 2 -eq 0)) { 'D'*64 } else { 'B'*64 }
    $handshake = if (-not $global:fixtureNoHandshake) { [DateTime]::UtcNow }
    return [pscustomobject]@{ PeerSha256=$hash; InterfaceLuid=[uint64]11; DriverVersion=123; Tx=[uint64]$value; Rx=[uint64]$value; LastHandshakeUtc=$handshake }
}
function Get-NetAdapter {
    param([switch]$IncludeHidden)
    if ($global:fixturePhase -eq 'Active') { return [pscustomobject]@{ Name='Kermaria VPN 1234567890abcdef1234567890abcdef'; ifIndex=42; InterfaceGuid='{ae8ddf5a-8ec0-4c03-9f63-c08fab300001}' } }
}
function Get-NetIPAddress {
    param([string]$AddressFamily,[uint32]$InterfaceIndex)
    if ($global:fixturePhase -eq 'Active') { return [pscustomobject]@{IPAddress='10.42.0.1';PrefixLength=32;InterfaceIndex=42} }
}
function Get-NetRoute { param([string]$AddressFamily) return @() }
function Find-NetRoute {
    param([string]$RemoteIPAddress)
    $index = if ($global:fixtureBadRoute) { 43 } else { 42 }
    return [pscustomobject]@{DestinationPrefix='10.42.0.2/32';InterfaceIndex=$index;NextHop='0.0.0.0'}
}
$global:fixtureReceipts=@{}; $global:fixtureReads=0; $global:fixtureNoTraffic=$false; $global:fixturePeerChanged=$false; $global:fixtureBadRoute=$false; $global:fixtureObservationCode=''
$global:fixtureNoHandshake = $false
$global:fixtureMissingPath = [IO.Path]::Combine([IO.Path]::GetPathRoot($env:SystemRoot), ('wireguard-recipe-absent-' + [guid]::NewGuid().ToString('N')), 'wireguard.dll')
$run = [guid]::NewGuid()
function Run-Phase([string]$Phase) {
    $global:fixturePhase = $Phase; $global:fixtureResult = $null
    $args = @{ Phase=$Phase; RunId=$run; OutputPath='unused'; HostPipe='fixture'; StateRoot='C:\fixture'; AdapterName='Kermaria VPN 1234567890abcdef1234567890abcdef';
        LibraryPath='C:\fixture\wireguard.dll'; LibrarySha256=('A'*64); LocalIp='10.42.0.1'; PeerIp='10.42.0.2';
        ActiveReceipt='active'; BaselineReceipt='baseline'; ClosedReceipt='closed' }
    & $fixtureScript @args | Out-Null
    if ($null -eq $global:fixtureResult) { throw 'no fixture receipt' }
    return $global:fixtureResult
}
function Assert-FixtureRefusal([string]$Phase, [string]$ExpectedCode) {
    $rejected = $false
    try { Run-Phase $Phase 2>$null | Out-Null } catch { $rejected = $true }
    if (-not $rejected -or $global:fixtureResult.verdict -cne 'FAIL' -or $global:fixtureResult.errorCode -cne $ExpectedCode) {
        throw "Fixture did not get expected refusal: $Phase / $ExpectedCode"
    }
}
$global:fixtureReceipts['baseline'] = Run-Phase 'Baseline'
$global:fixtureReceipts['active'] = Run-Phase 'Active'
$sha = [Security.Cryptography.SHA256]::Create()
try { $expectedInterfaceHash = [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes('AE8DDF5A-8EC0-4C03-9F63-C08FAB300001'))).Replace('-','') }
finally { $sha.Dispose() }
if ($global:fixtureReceipts['active'].interfaceIdSha256 -cne $expectedInterfaceHash) { throw 'interface GUID canonicalization mismatch' }
$global:fixtureReceipts['closed'] = Run-Phase 'Closed'
$combined = Run-Phase 'Compare'
if ($combined.verdict -ne 'PASS' -or $combined.scope -cne 'server_native_observation_only' -or
    $global:fixtureReceipts['active'].ledgerState -ne 'active') { throw 'fixture workflow or proof scope differs' }
$activeStream = [IO.MemoryStream]::new([Text.Encoding]::UTF8.GetBytes(($global:fixtureReceipts['active'] | ConvertTo-Json -Depth 8)))
try { $expectedActiveHash = (Get-FileHash -InputStream $activeStream -Algorithm SHA256).Hash }
finally { $activeStream.Dispose() }
if ($global:fixtureReceipts['closed'].activeReceiptSha256 -cne $expectedActiveHash -or
    $combined.activeReceiptSha256 -cne $expectedActiveHash) { throw 'Closed or Compare digest differs from the Active receipt bytes' }

# Keep the run, host, lease and samples unchanged. Swap only the active network observation.
$originalIndex = $global:fixtureReceipts['active'].interfaceIndex
$global:fixtureReceipts['active'].interfaceIndex = $originalIndex + 1
Assert-FixtureRefusal 'Compare' 'closed_active_receipt_mismatch'
$global:fixtureReceipts['active'].interfaceIndex = $originalIndex

$global:fixtureReceipts['closed'].Remove('activeReceiptSha256')
Assert-FixtureRefusal 'Compare' 'closed_active_receipt_mismatch'
$global:fixtureReceipts['closed'].activeReceiptSha256 = $expectedActiveHash
$originalLease = $global:fixtureReceipts['closed'].leaseIdSha256
$global:fixtureReceipts['closed'].leaseIdSha256 = 'D' * 64
Assert-FixtureRefusal 'Compare' 'receipt_sequence_invalid'
$global:fixtureReceipts['closed'].leaseIdSha256 = $originalLease
$global:fixtureReceipts['active'].verdict = 'FAIL'
Assert-FixtureRefusal 'Compare' 'receipt_invalid'
$global:fixtureReceipts['active'].verdict = 'PASS'

# An incomplete Active receipt must fail before Closed can bless its hash.
$activeFixture = $global:fixtureReceipts['active']
$originalHandshake = $activeFixture.first.handshakeUtc
$activeFixture.first.Remove('handshakeUtc')
Assert-FixtureRefusal 'Closed' 'handshake_missing_or_stale'

# Even an already-linked receipt must have evidence fresh at capture time.
$activeFixture.first.handshakeUtc = ([DateTimeOffset]$activeFixture.second.timestampUtc).AddSeconds(-181).ToString('o')
$staleStream = [IO.MemoryStream]::new([Text.Encoding]::UTF8.GetBytes(($activeFixture | ConvertTo-Json -Depth 8)))
try { $global:fixtureReceipts['closed'].activeReceiptSha256 = (Get-FileHash -InputStream $staleStream -Algorithm SHA256).Hash }
finally { $staleStream.Dispose() }
Assert-FixtureRefusal 'Compare' 'handshake_missing_or_stale'
$global:fixtureReceipts['closed'].activeReceiptSha256 = $expectedActiveHash
$activeFixture.first.handshakeUtc = ([DateTimeOffset]$activeFixture.second.timestampUtc).AddSeconds(1).ToString('o')
Assert-FixtureRefusal 'Closed' 'handshake_missing_or_stale'
$activeFixture.first.handshakeUtc = $originalHandshake

$global:fixtureNoTraffic = $true
Assert-FixtureRefusal 'Active' 'bidirectional_counters_not_increasing'
$global:fixtureNoTraffic = $false; $global:fixtureNoHandshake = $true
Assert-FixtureRefusal 'Active' 'handshake_missing_or_stale'
$global:fixtureNoHandshake = $false; $global:fixturePeerChanged = $true
$rejected = $false
try { Run-Phase 'Active' 2>$null | Out-Null } catch { $rejected = $true }
if (-not $rejected) { throw 'peer change accepted' }
$global:fixturePeerChanged = $false; $global:fixtureBadRoute = $true
$rejected = $false
try { Run-Phase 'Active' 2>$null | Out-Null } catch { $rejected = $true }
if (-not $rejected) { throw 'wrong route accepted' }
$global:fixtureBadRoute = $false
foreach ($code in @('wireguard_dll_file_unavailable','wireguard_dll_hash_check_failed','wireguard_dll_load_failed',
    'wireguard_dll_exports_unavailable','wireguard_running_driver_unavailable','wireguard_adapter_open_failed',
    'wireguard_interface_identity_unavailable_or_mismatch','wireguard_peer_query_failed','wireguard_peer_response_invalid')) {
    $global:fixtureObservationCode = $code; $rejected = $false
    try { Run-Phase 'Active' 2>$null | Out-Null } catch { $rejected = $true }
    if (-not $rejected -or $global:fixtureResult.verdict -ne 'FAIL' -or $global:fixtureResult.errorCode -cne $code) { throw "observation stage not preserved: $code" }
}
$global:fixtureObservationCode = 'native_missing'; $rejected = $false
try { Run-Phase 'Active' 2>$null | Out-Null } catch { $rejected = $true }
if (-not $rejected -or $global:fixtureResult.errorCode -cne 'wireguard_dll_file_unavailable') { throw 'native exception did not reach receipt' }
$global:fixtureObservationCode = ''
$global:fixtureReceipts['closed'].hostIdentitySha256 = 'D' * 64
$rejected = $false
try { Run-Phase 'Compare' 2>$null | Out-Null } catch { $rejected = $true }
if (-not $rejected) { throw 'host identity change accepted' }
Write-Output 'PASS SYNTHETIC recipe flow: exact Active receipt correlation, evidence scope and expected refusals. No pipe, adapter, driver or network queried.'
