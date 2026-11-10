$ErrorActionPreference = 'Stop'
$source = 'D:\KermariaVPN-Speed8-20261110\client.vhdx'
$destination = 'F:\KermariaVPN\LAB-Speed8-20261110\client\client.vhdx'
$id = 'd65dce9c-1f70-4285-b57d-f2cbeb847b72'
$hash = (Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash
$session = New-PSSession -ComputerName 'KERMARIA-SRV-01.home.bzh'
try {
    Invoke-Command -Session $session -ArgumentList $destination,$id,$hash -ScriptBlock {
        param($disk,$vmId,$expectedHash)
        $ErrorActionPreference = 'Stop'
        $vm = Get-VM -Id $vmId
        if ($vm.Name -cne 'KVP-SPEED8-CLIENT-20261110' -or $vm.State -ne 'Off') { throw 'Identité ou état de VM inattendu.' }
        if ((Get-FileHash -LiteralPath $disk -Algorithm SHA256).Hash -cne $expectedHash) { throw 'Empreinte du disque différente.' }
        $vhd = Get-VHD -Path $disk
        if ($vhd.ParentPath -or $vhd.Attached) { throw 'Disque non autonome ou déjà attaché.' }
        if (Get-VMHardDiskDrive -VMName $vm.Name) { throw 'Un disque est déjà attaché.' }
        Add-VMHardDiskDrive -VMName $vm.Name -ControllerType IDE -ControllerNumber 0 -ControllerLocation 0 -Path $disk
        Get-VMHardDiskDrive -VMName $vm.Name | Select-Object VMName,Path,ControllerType,ControllerNumber,ControllerLocation
    }
} finally { Remove-PSSession $session }
