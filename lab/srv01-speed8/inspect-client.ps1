$ErrorActionPreference = 'Stop'
$vmId = 'd65dce9c-1f70-4285-b57d-f2cbeb847b72'
$secretPath = Join-Path $env:LOCALAPPDATA 'KermariaVPN\BuildRuns\client-protocols-20261110\lab-runtime\windows-admin.secret'
$password = ConvertTo-SecureString ([IO.File]::ReadAllText($secretPath).Trim()) -AsPlainText -Force
$credential = [pscredential]::new('.\Administrateur', $password)
$session = New-PSSession -ComputerName 'KERMARIA-SRV-01.home.bzh'
try {
    Invoke-Command -Session $session -ArgumentList $vmId,$credential -ScriptBlock {
        param($id,$guestCredential)
        $ErrorActionPreference = 'Stop'
        $vm = Get-VM -Id $id
        if ($vm.Name -cne 'KVP-SPEED8-CLIENT-20261110' -or $vm.State -ne 'Running') { throw 'Identité ou état de VM inattendu.' }
        Invoke-Command -VMId $vm.Id -Credential $guestCredential -ScriptBlock {
            $cs = Get-CimInstance Win32_ComputerSystem
            $product = Get-CimInstance Win32_ComputerSystemProduct
            [pscustomobject]@{ Name=$env:COMPUTERNAME; Manufacturer=$cs.Manufacturer; Model=$cs.Model; SmbiosUuid=$product.UUID; CpuCount=$env:NUMBER_OF_PROCESSORS; MemoryBytes=$cs.TotalPhysicalMemory; Adapters=@(Get-NetAdapter | Select-Object Name,MacAddress,Status) }
        }
    }
} finally { Remove-PSSession $session }
