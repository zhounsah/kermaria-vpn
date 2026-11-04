param([Parameter(Mandatory=$true)][string]$CredentialFile)
$ErrorActionPreference = 'Stop'
$cred = Import-Clixml -LiteralPath $CredentialFile
$result = Invoke-Command -ComputerName 'KERMARIA-SRV-01.home.bzh' -ArgumentList $cred -ErrorAction Stop -ScriptBlock {
    param($guestCredential)
    $names = @('KVP-P10-CLIENT-B','KVP-P10-NDIS-QUAL-01','KVP-P10-NDIS-TEST-01','KVP-P10-SERVER','KVP-WDK-BUILD-LAB')
    $vms = foreach($name in $names) {
        $vm=Get-VM -Name $name -ErrorAction Stop
        [pscustomobject]@{Name=$vm.Name;Id=[string]$vm.Id;State=[string]$vm.State;Generation=$vm.Generation;SecureBoot=[string](Get-VMFirmware -VM $vm).SecureBoot;Networks=@(Get-VMNetworkAdapter -VM $vm | Select-Object Name,SwitchName,MacAddress);Checkpoints=@(Get-VMSnapshot -VM $vm | Select-Object Name,Id,CreationTime)}
    }
    $b = Get-VM -Id '6ccfd791-95fb-407e-8836-0f16d4f20d7e' -ErrorAction Stop
    if($b.Name -ne 'KVP-P10-CLIENT-B' -or $b.State -ne 'Running'){throw 'Identité ou état inattendu pour B.'}
    $guest=Invoke-Command -VMId $b.Id -Credential $guestCredential -ErrorAction Stop -ScriptBlock {
        $os=Get-CimInstance Win32_OperatingSystem
        $dg=Get-CimInstance -Namespace 'root\Microsoft\Windows\DeviceGuard' -ClassName Win32_DeviceGuard -ErrorAction Stop
        $bcd=@(& bcdedit.exe /enum '{current}')
        if($LASTEXITCODE -ne 0){throw "bcdedit a échoué : $LASTEXITCODE"}
        [pscustomobject]@{Hostname=$env:COMPUTERNAME;Windows=$os.Caption;Version=$os.Version;Build=$os.BuildNumber;SecureBoot=Confirm-SecureBootUEFI;VBS=$dg.VirtualizationBasedSecurityStatus;SecurityServicesRunning=@($dg.SecurityServicesRunning);BcdTestSigning=@($bcd | Where-Object {$_ -match 'testsigning'});KermariaDevices=@(Get-PnpDevice | Where-Object FriendlyName -match 'Kermaria' | Select-Object Status,Class,FriendlyName,InstanceId);Net=@(Get-NetAdapter | Select-Object Name,Status,MacAddress,InterfaceDescription)}
    }
    [pscustomobject]@{Utc=[DateTime]::UtcNow.ToString('o');VMs=@($vms);Switches=@(Get-VMSwitch | Where-Object Name -like 'vSwitch-KVP-*' | ForEach-Object { [pscustomobject]@{Name=$_.Name;SwitchType=[string]$_.SwitchType} });ISOs=@(Get-ChildItem -LiteralPath C:\ISO -File -Filter '*.iso' | Select-Object Name,Length,LastWriteTimeUtc);VolumeF=Get-Volume -DriveLetter F | Select-Object DriveLetter,FileSystem,SizeRemaining,HealthStatus;ClientB=$guest | Select-Object Hostname,Windows,Version,Build,SecureBoot,VBS,SecurityServicesRunning,BcdTestSigning,KermariaDevices,Net}
}
$result | Select-Object Utc,VMs,Switches,ISOs,VolumeF,ClientB | ConvertTo-Json -Depth 8
