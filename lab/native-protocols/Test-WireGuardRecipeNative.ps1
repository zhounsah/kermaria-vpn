$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$errors = $null
[void][System.Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot 'Invoke-WireGuardNativeRecipe.ps1'), [ref]$null, [ref]$errors)
if ($errors.Count -ne 0) { throw 'recipe script syntax invalid' }
Add-Type -LiteralPath (Join-Path $PSScriptRoot 'WireGuardRecipeNative.cs')
function Put32([byte[]]$Buffer,[int]$Offset,[uint32]$Value) { [BitConverter]::GetBytes($Value).CopyTo($Buffer,$Offset) }
function Put64([byte[]]$Buffer,[int]$Offset,[uint64]$Value) { [BitConverter]::GetBytes($Value).CopyTo($Buffer,$Offset) }
function Deny([scriptblock]$Action) { $rejected=$false; try { & $Action | Out-Null } catch { $rejected=$true }; if (-not $rejected) { throw 'invalid observation accepted' } }
$peer = [byte[]](10,42,0,2)
$buf = [byte[]]::new(240)
Put32 $buf 72 1; Put32 $buf 80 1; Put32 $buf 208 1
[Array]::Fill[byte]($buf, 7, 88, 32)
$peer.CopyTo($buf,216); $buf[232]=2; $buf[234]=32
Put64 $buf 184 21; Put64 $buf 192 34
$when = [DateTime]::UtcNow.AddSeconds(-5)
Put64 $buf 200 ([uint64]$when.ToFileTimeUtc())
$s = [WireGuardRecipeNative]::Parse($buf,240,42,$peer)
if ($s.Tx -ne 21 -or $s.Rx -ne 34 -or $s.InterfaceIndex -ne 42 -or $s.PeerSha256.Length -ne 64 -or
    $null -eq $s.LastHandshakeUtc -or [Math]::Abs(($s.LastHandshakeUtc - $when).TotalSeconds) -gt 1) { throw 'fixture parse mismatch' }
Deny { [WireGuardRecipeNative]::Parse($buf,239,42,$peer) }
Deny { [WireGuardRecipeNative]::Parse($buf,240,0,$peer) }
Deny { [WireGuardRecipeNative]::Parse($buf,240,42,[byte[]](10,42,0,3)) }
Put32 $buf 208 2; Deny { [WireGuardRecipeNative]::Parse($buf,240,42,$peer) }; Put32 $buf 208 1
$buf[234]=24; Deny { [WireGuardRecipeNative]::Parse($buf,240,42,$peer) }; $buf[234]=32
Put32 $buf 80 0; Deny { [WireGuardRecipeNative]::Parse($buf,240,42,$peer) }; Put32 $buf 80 1
Put64 $buf 200 ([uint64]::MaxValue); Deny { [WireGuardRecipeNative]::Parse($buf,240,42,$peer) }
[Array]::Clear($buf,0,$buf.Length)
function Hash-Bytes([byte[]]$Bytes) {
    $sha=[Security.Cryptography.SHA256]::Create()
    try { [BitConverter]::ToString($sha.ComputeHash($Bytes)).Replace('-','') } finally { $sha.Dispose() }
}
$leaseId = [guid]::NewGuid().ToString('D'); $adapterId = [guid]::NewGuid().ToString('D')
$peerHash = 'A' * 64
$proof = [ordered]@{ leaseId=$leaseId; interfaceLuid=11; protocol='wireguard'; authenticated=$true; createdAfterStage=$true; interfaceGuid=$adapterId;
    clientIp='10.42.0.2'; peerIp='10.42.0.1'; actualCryptoIdentity=('wireguard-public-key-sha256:' + $peerHash) }
$lease = [ordered]@{ leaseId=$leaseId; state='active'; context=@{ leaseId=$leaseId; protocol='wireguard'; expiresAt=[DateTimeOffset]::UtcNow.AddMinutes(1).ToString('o') }; proof=$proof }
$doc = [ordered]@{ schema='kermaria-native-host-ledger-v1'; identity=[guid]::NewGuid().ToString('D'); configDigest=('B' * 64);
    epoch=1; sequence=2; leases=@($lease) }
function Sample-Ledger([string]$Phase,[string]$IdHash,[string]$ExpectedPeer) {
    $data=[Text.Encoding]::UTF8.GetBytes(($doc | ConvertTo-Json -Depth 8 -Compress))
    $anchor=[ordered]@{identity=$doc.identity;configDigest=$doc.configDigest;epoch=$doc.epoch;sequence=$doc.sequence;digest=(Hash-Bytes $data)}
    $anchorBytes=[Text.Encoding]::UTF8.GetBytes(($anchor | ConvertTo-Json -Compress))
    [WireGuardRecipeNative]::ParseLedger($anchorBytes,$data,$Phase,$IdHash,$ExpectedPeer,$adapterId,'10.42.0.1','10.42.0.2',11)
}
$active = Sample-Ledger 'Active' '' $peerHash
if ($active.State -cne 'active' -or $active.LeaseIdSha256.Length -ne 64) { throw 'active ledger not recognized' }
Deny { Sample-Ledger 'Active' '' ('C' * 64) }
Deny { Sample-Ledger 'Baseline' '' '' }
$proof.authenticated=$false; Deny { Sample-Ledger 'Active' '' $peerHash }; $proof.authenticated=$true
$proof.interfaceLuid=12; Deny { Sample-Ledger 'Active' '' $peerHash }; $proof.interfaceLuid=11
$proof.leaseId=[guid]::NewGuid().ToString('D'); Deny { Sample-Ledger 'Active' '' $peerHash }; $proof.leaseId=$leaseId
$lease.context.expiresAt=[DateTimeOffset]::UtcNow.AddMinutes(-1).ToString('o'); Deny { Sample-Ledger 'Active' '' $peerHash }
$lease.state='closed'; $closed = Sample-Ledger 'Closed' $active.LeaseIdSha256 ''
if ($closed.State -cne 'closed') { throw 'closed ledger not recognized' }
Deny { Sample-Ledger 'Closed' ('D' * 64) '' }
$idle = Sample-Ledger 'Baseline' '' ''
if ($idle.State -cne 'idle') { throw 'idle ledger not recognized' }
$fakeData=[Text.Encoding]::UTF8.GetBytes(($doc | ConvertTo-Json -Depth 8 -Compress))
$wrongAnchor=[Text.Encoding]::UTF8.GetBytes(([ordered]@{identity=$doc.identity;configDigest=$doc.configDigest;epoch=$doc.epoch;sequence=$doc.sequence;digest=('0'*64)} | ConvertTo-Json -Compress))
Deny { [WireGuardRecipeNative]::ParseLedger($wrongAnchor,$fakeData,'Baseline','','','','','',0) }
$missing = [IO.Path]::Combine([IO.Path]::GetPathRoot($env:SystemRoot), ('wireguard-recipe-absent-' + [guid]::NewGuid().ToString('N')), 'wireguard.dll')
if (Test-Path -LiteralPath $missing) { throw 'unexpected missing-file fixture collision' }
$missingCode = $null
try { [WireGuardRecipeNative]::Read($missing,('A'*64),'unused',42,[byte[]](10,42,0,2)) | Out-Null }
catch { $missingCode = $_.Exception.InnerException.Code }
if ($missingCode -cne 'wireguard_dll_file_unavailable') { throw 'missing DLL stage not reported' }
$badAnchor=[Text.Encoding]::UTF8.GetBytes('{}'); $badLedger=[Text.Encoding]::UTF8.GetBytes('{}')
Deny { [WireGuardRecipeNative]::ParseLedger($badAnchor,$badLedger,'Baseline','','','','','',0) }
Write-Output 'PASS recipe syntax, peer ABI and host ledger fixtures; no adapter or driver queried.'
