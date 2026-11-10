param([Parameter(Mandatory)][guid]$ExpectedSmbiosUuid)
$ErrorActionPreference = 'Stop'
$vmId = 'd65dce9c-1f70-4285-b57d-f2cbeb847b72'
$secretPath = Join-Path $env:LOCALAPPDATA 'KermariaVPN\BuildRuns\client-protocols-20261110\lab-runtime\windows-admin.secret'
$password = ConvertTo-SecureString ([IO.File]::ReadAllText($secretPath).Trim()) -AsPlainText -Force
$credential = [pscredential]::new('.\Administrateur', $password)
$session = New-PSSession -ComputerName 'KERMARIA-SRV-01.home.bzh'
try {
    Invoke-Command -Session $session -ArgumentList $vmId,$credential,$ExpectedSmbiosUuid -ScriptBlock {
        param($id,$guestCredential,$smbiosUuid)
        $vm = Get-VM -Id $id -ErrorAction Stop
        if ($vm.Name -cne 'KVP-SPEED8-CLIENT-20261110' -or $vm.State -ne 'Running') { throw 'Identité ou état de VM inattendu.' }
        Invoke-Command -VMId $vm.Id -Credential $guestCredential -ArgumentList $smbiosUuid -ScriptBlock {
            param($expectedId)
            $ErrorActionPreference = 'Stop'
            $product = Get-CimInstance Win32_ComputerSystemProduct
            $cs = Get-CimInstance Win32_ComputerSystem
            if ([guid]$product.UUID -ne [guid]$expectedId -or $cs.Manufacturer -ne 'Microsoft Corporation' -or $cs.Model -ne 'Virtual Machine') { throw 'Identité invité inattendue.' }
            if ($env:COMPUTERNAME -notin @('KVP-NATIVE-LAB','KVP-SPEED8-CLI')) { throw 'Nom invité inattendu.' }
            $adapter = @(Get-NetAdapter | Where-Object { ($_.MacAddress -replace '[:-]','') -eq '00155D77AA10' })
            if ($adapter.Count -ne 1) { throw 'Carte de transport ambiguë.' }
            $existing = @(Get-NetIPAddress -InterfaceIndex $adapter[0].ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object IPAddress -eq '198.18.90.2')
            if (-not $existing) { New-NetIPAddress -InterfaceIndex $adapter[0].ifIndex -IPAddress '198.18.90.2' -PrefixLength 30 | Out-Null }
            if ($env:COMPUTERNAME -ne 'KVP-SPEED8-CLI') { Rename-Computer -NewName 'KVP-SPEED8-CLI' -Force; 'REDÉMARRAGE REQUIS' }
            [pscustomobject]@{Name=$env:COMPUTERNAME; SmbiosUuid=$product.UUID; Adapter=$adapter[0].Name; Mac=$adapter[0].MacAddress}
        }
    }
} finally { Remove-PSSession $session }
