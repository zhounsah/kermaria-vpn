$ErrorActionPreference = 'Stop'
$session = New-PSSession -ComputerName 'KERMARIA-SRV-01.home.bzh'
try {
    Invoke-Command -Session $session -ScriptBlock {
        $ErrorActionPreference = 'Stop'
        $vm = Get-VM -Id 'd65dce9c-1f70-4285-b57d-f2cbeb847b72'
        if ($vm.Name -cne 'KVP-SPEED8-CLIENT-20261110' -or $vm.State -ne 'Off' -or $vm.ProcessorCount -ne 8 -or $vm.MemoryStartup -ne 4GB -or $vm.DynamicMemoryEnabled) { throw 'Configuration de VM inattendue.' }
        $disks = @(Get-VMHardDiskDrive -VMName $vm.Name)
        if ($disks.Count -ne 1 -or $disks[0].Path -cne 'F:\KermariaVPN\LAB-Speed8-20261110\client\client.vhdx') { throw 'Disque de VM inattendu.' }
        $adapter = @(Get-VMNetworkAdapter -VMName $vm.Name)
        if ($adapter.Count -ne 1 -or $adapter[0].SwitchName -cne 'KVP-SPEED8' -or $adapter[0].MacAddress -cne '00155D77AA10') { throw 'Carte ou switch inattendu.' }
        if ((Get-VMSwitch -Name 'KVP-SPEED8').SwitchType -ne 'Private') { throw 'Switch non privé.' }
        Start-VM -VM $vm
        Get-VM -Id $vm.Id | Select-Object Name,Id,State,ProcessorCount,MemoryStartup,DynamicMemoryEnabled
    }
} finally { Remove-PSSession $session }
