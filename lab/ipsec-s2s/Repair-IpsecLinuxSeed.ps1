[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
if ($env:COMPUTERNAME -cne 'KERMARIA-SRV-01') { throw 'WRONG_HYPERV_HOST' }
$root = 'F:\KermariaVPN\VM\IPSEC-S2S-20261202'
$vm = Get-VM -Id 'decccc50-034d-4743-a326-43788b270638'
if ($vm.Name -cne 'KVP-IPSEC-S2S-LINUX' -or $vm.State -ne 'Running' -or @(Get-VMSnapshot -VM $vm).Count -ne 0) { throw 'VM_OR_CHECKPOINT_MISMATCH' }
$nics = @(Get-VMNetworkAdapter -VM $vm)
if ($nics.Count -ne 2) { throw 'WRONG_NIC_COUNT' }
foreach ($pair in @(@('Transport','KVP-IPSEC-S2S-WAN'),@('LAN','KVP-IPSEC-S2S-LAN-B'))) {
    $nic = @($nics | Where-Object Name -ceq $pair[0])
    if ($nic.Count -ne 1 -or $nic[0].SwitchName -cne $pair[1] -or (Get-VMSwitch -Name $pair[1]).SwitchType -ne 'Private' -or $nic[0].MacAddress -notmatch '^[0-9A-Fa-f]{12}$' -or $nic[0].MacAddress -eq '000000000000') { throw 'WRONG_NIC' }
}
$folder = Join-Path $root 'KVP-IPSEC-S2S-LINUX'
$oldSeed = Join-Path $folder 'seed'
$newSeed = Join-Path $folder 'seed-v2'
$newIso = Join-Path $folder 'seed-v2.iso'
if ((Test-Path -LiteralPath $newSeed) -or (Test-Path -LiteralPath $newIso)) { throw 'SEED_V2_EXISTS' }
$dvd = @(Get-VMDvdDrive -VM $vm)
if ($dvd.Count -ne 1 -or $dvd[0].Path -cne (Join-Path $folder 'seed.iso')) { throw 'UNEXPECTED_DVD' }
Checkpoint-VM -VM $vm -SnapshotName 'IPSEC-S2S-LINUX-PRE-NETWORK'
$snapshot = @(Get-VMSnapshot -VM $vm -Name 'IPSEC-S2S-LINUX-PRE-NETWORK')
if ($snapshot.Count -ne 1) { throw 'CHECKPOINT_NOT_CONFIRMED' }
Stop-VM -VM $vm
if ((Get-VM -Id $vm.Id).State -ne 'Off') { throw 'GRACEFUL_SHUTDOWN_NOT_CONFIRMED' }
New-Item -ItemType Directory -Path $newSeed | Out-Null
Copy-Item -LiteralPath (Join-Path $oldSeed 'user-data') -Destination (Join-Path $newSeed 'user-data')
function Mac([string]$raw) { ($raw.ToLowerInvariant() -split '(..)' | Where-Object { $_ }) -join ':' }
$wan = Mac (($nics | Where-Object Name -ceq 'Transport').MacAddress)
$lan = Mac (($nics | Where-Object Name -ceq 'LAN').MacAddress)
$network = @"
version: 2
ethernets:
  wan:
    match: {macaddress: '$wan'}
    set-name: wan0
    addresses: [198.18.30.2/24]
  lan:
    match: {macaddress: '$lan'}
    set-name: lan0
    addresses: [198.18.32.1/24]
"@
[IO.File]::WriteAllText((Join-Path $newSeed 'network-config'),$network,[Text.UTF8Encoding]::new($false))
[IO.File]::WriteAllText((Join-Path $newSeed 'meta-data'),"instance-id: kvp-ipsec-s2s-20261202-v2`nlocal-hostname: kvp-ipsec-peer`n",[Text.UTF8Encoding]::new($false))
& 'C:\Program Files (x86)\Windows Kits\10\Assessment and Deployment Kit\Deployment Tools\amd64\Oscdimg\oscdimg.exe' -m -o -j1 -lCIDATA $newSeed $newIso | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'SEED_CREATION_FAILED' }
Set-VMDvdDrive -VMDvdDrive $dvd[0] -Path $newIso
Start-VM -VM $vm
[pscustomobject]@{utc=[datetime]::UtcNow.ToString('o');vm=$vm.Name;vmId=$vm.Id;checkpoint=$snapshot[0].Name;checkpointId=$snapshot[0].Id;seed=$newIso;state=(Get-VM -Id $vm.Id).State.ToString()} | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $root 'linux-seed-v2.json') -Encoding UTF8
