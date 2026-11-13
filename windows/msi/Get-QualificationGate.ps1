# Prévol Hyper-V en lecture seule, borné à la VM jetable MSI explicitement désignée.
[CmdletBinding()]
param([Parameter(Mandatory)][guid]$ExpectedCheckpointId)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$hypervHost = 'KERMARIA-SRV-01.home.bzh'
$expectedId = [guid]'0dd01d15-a487-40e0-956a-bd07318ab7d5'
if ($ExpectedCheckpointId -eq [guid]::Empty) { throw 'Checkpoint non indiqué.' }
$vm = Get-VM -ComputerName $hypervHost -Name 'KVP-RC2-MSI-QUAL-01' -ErrorAction Stop
if ($vm.Id -ne $expectedId -or $vm.State.ToString() -ne 'Running') { throw 'Identité ou état de la VM non conforme.' }
$disks = @(Get-VMHardDiskDrive -VM $vm -ErrorAction Stop)
if ($disks.Count -eq 0 -or @($disks | Where-Object { $_.Path -notlike 'F:\KermariaVPN\VM\KVP-RC2-MSI-QUAL-01\*' }).Count -gt 0) { throw 'Disques hors arborescence attendue.' }
$adapters = @(Get-VMNetworkAdapter -VM $vm -ErrorAction Stop)
if ($adapters.Count -eq 0) { throw 'Aucun adaptateur privé.' }
$switches = @(Get-VMSwitch -ComputerName $hypervHost -ErrorAction Stop)
foreach ($adapter in $adapters) {
    $matched = @($switches | Where-Object { $_.Name -eq $adapter.SwitchName })
    if ($matched.Count -ne 1 -or $matched[0].SwitchType.ToString() -ne 'Private') { throw 'Réseau non privé ou indéterminé.' }
}
$checkpoint = @(Get-VMSnapshot -VM $vm -ErrorAction Stop | Where-Object { $_.Id -eq $ExpectedCheckpointId })
if ($checkpoint.Count -ne 1) { throw 'Checkpoint exact absent ou ambigu.' }
[pscustomobject]@{
    scope = 'LAB_ONLY_READ_ONLY'; observed_utc = [DateTimeOffset]::UtcNow.ToString('o'); hyperv_host = $hypervHost
    vm_name = $vm.Name; vm_id = $vm.Id.ToString(); state = $vm.State.ToString()
    disks = @($disks | ForEach-Object { $_.Path }); switches = @($adapters | ForEach-Object { $_.SwitchName })
    checkpoint_id = $checkpoint[0].Id.ToString(); checkpoint_name = $checkpoint[0].Name
    checkpoint_created = $checkpoint[0].CreationTime.ToString('o')
    note = 'Un checkpoint existant ne prouve pas sa restauration ni la correspondance avec l’état invité actuel.'
} | ConvertTo-Json -Depth 5
