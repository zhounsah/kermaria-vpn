param([switch]$Effectuer)
$ErrorActionPreference='Stop'
if ($env:COMPUTERNAME -ne 'KERMARIA-SRV-01') { throw 'Hôte inattendu' }
$root='F:\KermariaVPN\LAB_ONLY\softether-flex-20261110'
if ([IO.Path]::GetFullPath($root) -ne $root -or !(Test-Path -LiteralPath $root)) { throw 'Racine LAB absente ou différente' }
$targets=@(
    @{Name='KVP-SOFTETHER-FLEX-LINUX-A-20261110'; Id='15583512-da2a-48b5-a663-79cb10c88b0a'},
    @{Name='KVP-SOFTETHER-FLEX-LINUX-B-20261110'; Id='cc3c952e-48bf-4c1b-8d1c-272fde803030'},
    @{Name='KVP-SOFTETHER-FLEX-GENERIC-A-20261110'; Id='1fdd3eb3-7db6-46f4-804d-6f6e7ed5ff30'}
)
$switchId=[guid]'f9385e6e-ac3d-4e59-9738-104ae547332a'
$switch=Get-VMSwitch -Id $switchId -ErrorAction SilentlyContinue
if ($switch -and ($switch.Name -ne 'vSwitch-KVP-SOFTETHER-FLEX-20261110' -or $switch.SwitchType -ne 'Private')) { throw 'Switch différent' }
$relay=Get-VM -Id ([guid]'5e5f9cc6-3c44-47db-b4b4-80926b87e78d') -ErrorAction Stop
if ($relay.Name -ne 'KVP-V213-SERVER-CLEAN-20261108') { throw 'VM relais différente' }
$adapter=@(Get-VMNetworkAdapter -VM $relay | Where-Object Name -eq 'KVP-FLEX-LAB-20261110')
if ($adapter.Count -gt 1 -or ($adapter.Count -eq 1 -and ($adapter[0].MacAddress -ne '00155DFA1001' -or $adapter[0].SwitchName -ne 'vSwitch-KVP-SOFTETHER-FLEX-20261110'))) { throw 'Carte relais différente' }
foreach ($target in $targets) {
    $vm=Get-VM -Id ([guid]$target.Id) -ErrorAction SilentlyContinue
    if ($vm -and ($vm.Name -ne $target.Name -or -not $vm.Path.StartsWith($root+'\',[StringComparison]::OrdinalIgnoreCase))) { throw 'VM ou chemin différent' }
}
if (-not $Effectuer) {
    [pscustomobject]@{Mode='PREVISUALISATION';VM=$targets;Carte=$adapter.Name;Switch=if($switch){$switch.Name};DossierConserve=$root}
    return
}
foreach ($target in $targets) {
    $vm=Get-VM -Id ([guid]$target.Id) -ErrorAction SilentlyContinue
    if ($vm) {
        if ($vm.State -ne 'Off') { Stop-VM -VM $vm -TurnOff -Force -ErrorAction Stop }
        Remove-VM -VM $vm -Force -ErrorAction Stop
    }
}
if ($adapter.Count -eq 1) { Remove-VMNetworkAdapter -VMNetworkAdapter $adapter[0] -ErrorAction Stop }
if ($switch) {
    $remaining=@(Get-VMNetworkAdapter -All | Where-Object SwitchName -eq $switch.Name)
    if ($remaining.Count -ne 0) { throw 'Switch toujours attaché : conservé' }
    Remove-VMSwitch -VMSwitch $switch -Force -ErrorAction Stop
}
foreach ($name in @('lab_ssh','lab_ssh.pub')) {
    $item=Join-Path $root $name
    if (Test-Path -LiteralPath $item -PathType Leaf) { Remove-Item -LiteralPath $item -Force }
}
[pscustomobject]@{Mode='NETTOYAGE_EFFECTUE';VMRestantes=@($targets | Where-Object {Get-VM -Id ([guid]$_.Id) -ErrorAction SilentlyContinue}).Count;SwitchRestant=[bool](Get-VMSwitch -Id $switchId -ErrorAction SilentlyContinue);CleRestante=(Test-Path -LiteralPath (Join-Path $root 'lab_ssh'));DossierPreuvesEtDisquesConserve=$root}
