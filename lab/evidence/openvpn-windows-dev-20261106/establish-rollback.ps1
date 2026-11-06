param([Parameter(Mandatory=$true)][pscredential]$GuestCredential,
      [Parameter(Mandatory=$true)][ValidateSet('KVP-P10-WPF-NATIVE-20261105','KVP-P10-SERVER')][string]$VmName)
$ErrorActionPreference='Stop'
Invoke-Command -ComputerName KERMARIA-SRV-01.home.bzh -ArgumentList $VmName,$GuestCredential -ScriptBlock {
    param($name,$credential)
    $ErrorActionPreference='Stop'
    $expected=@{'KVP-P10-WPF-NATIVE-20261105'='f3449f28-bf6d-44e1-9041-d376dcfae087';'KVP-P10-SERVER'='c31f4734-7a60-4851-8925-a4c70175a0e1'}
    $vm=Get-VM -Name $name
    if ($vm.Id.ToString() -ne $expected[$name] -or $vm.State -ne 'Running') { throw 'VM identity/state mismatch' }
    foreach($n in Get-VMNetworkAdapter -VM $vm){if((Get-VMSwitch -Id $n.SwitchId).SwitchType -ne 'Private'){throw 'Non-private switch'}}
    $snapshotName='KVP-OPENVPN-PREINSTALL-20261106'
    if(Get-VMSnapshot -VM $vm | Where-Object Name -eq $snapshotName){throw 'Checkpoint already exists; no overwrite'}
    $snapshot=Checkpoint-VM -VM $vm -SnapshotName $snapshotName -Passthru
    if(-not $snapshot.Id){throw 'Checkpoint identity missing'}
    $witness=Invoke-Command -VMId $vm.Id -Credential $credential -ScriptBlock {
        $ErrorActionPreference='Stop'
        $p='C:\LAB_ONLY\KVP-OpenVPN-rollback-witness-20261106.txt'
        if(Test-Path -LiteralPath $p){throw 'Witness already exists'}
        New-Item -ItemType Directory -Path C:\LAB_ONLY -Force | Out-Null
        [IO.File]::WriteAllText($p,'LAB_ONLY OpenVPN rollback witness 20261106')
        Test-Path -LiteralPath $p
    }
    if($witness -ne $true){throw 'Witness was not observed'}
    [pscustomobject]@{ObservedAtUtc=[datetime]::UtcNow.ToString('o');VmName=$name;VmId=[string]$vm.Id;CheckpointName=$snapshot.Name;CheckpointId=[string]$snapshot.Id;SnapshotType=[string]$snapshot.SnapshotType;WitnessCreated=$witness}
} | Select-Object * -ExcludeProperty PSComputerName,RunspaceId,PSShowComputerName
