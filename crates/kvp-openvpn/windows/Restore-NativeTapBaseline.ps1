# Retour ciblé après le banc : OpenVPN dynamic active aussi DHCP IPv6 sur TAP.
# Aucun module invité, arrêt de service, suppression de route ni changement d'ACL.
[CmdletBinding()]
param([Parameter(Mandatory)][ValidateSet('LAB_ONLY')][string]$Scope,
      [Parameter(Mandatory)][ValidateSet('wpf','server')][string]$Side,
      [Parameter(Mandatory)][pscredential]$GuestCredential,
      [Parameter(Mandatory)][string]$BaselineJson)
$ErrorActionPreference='Stop'
# AsHashtable conserve les clés value/Value des enums CIM historiques.
$baseline=Get-Content -LiteralPath $BaselineJson -Raw | ConvertFrom-Json -AsHashtable
$id=if($Side -eq 'wpf'){'f3449f28-bf6d-44e1-9041-d376dcfae087'}else{'c31f4734-7a60-4851-8925-a4c70175a0e1'}
$guid=if($Side -eq 'wpf'){'{83DA4E99-0737-40EE-82A6-44F0DCBE4F7F}'}else{'{A0BBD388-0265-45B2-A8DA-2B2713CB8E20}'}
$index=if($Side -eq 'wpf'){10}else{14}
if($baseline.VmId -ne $id){throw 'Baseline VM mismatch'}
$old=@($baseline.Guest.IpInterfaces | Where-Object {$_.InterfaceIndex -eq $index -and $_.AddressFamily.Value -eq 'IPv6'})
if($old.Count -ne 1 -or $old[0].Dhcp.Value -ne 'Disabled'){throw 'Unexpected original DHCP IPv6 mode'}
Invoke-Command -ComputerName KERMARIA-SRV-01.home.bzh -ArgumentList $id,$guid,$index,$GuestCredential -ScriptBlock {
    param($id,$guid,$index,$credential)
    $ErrorActionPreference='Stop'
    $vm=Get-VM -Id $id
    if($vm.State -ne 'Running' -or (Get-VMFirmware -VM $vm).SecureBoot -ne 'On'){throw 'VM state/protection changed'}
    foreach($nic in @(Get-VMNetworkAdapter -VM $vm)){if((Get-VMSwitch -Id $nic.SwitchId).SwitchType -ne 'Private'){throw 'Non-private switch'}}
    Invoke-Command -VMId $vm.Id -Credential $credential -ArgumentList $guid,$index -ScriptBlock {
        param($guid,$index)
        $ErrorActionPreference='Stop'
        $tap=Get-NetAdapter -InterfaceIndex $index
        if($tap.InterfaceGuid -ne $guid -or $tap.InterfaceDescription -ne 'TAP-Windows Adapter V9' -or $tap.Status -ne 'Disconnected'){throw 'TAP identity/state changed'}
        if(@(Get-Process -Name openvpn -ErrorAction SilentlyContinue).Count -ne 0){throw 'Tunnel process still exists'}
        if(@(Get-NetIPAddress | Where-Object IPAddress -like '10.253.125.*').Count){throw 'Tunnel address still exists'}
        $v4=Get-NetIPInterface -InterfaceIndex $index -AddressFamily IPv4
        $v6=Get-NetIPInterface -InterfaceIndex $index -AddressFamily IPv6
        if($v4.Dhcp -ne 'Enabled' -or $v6.Forwarding -ne 'Disabled'){throw 'Unexpected interface baseline'}
        $before=[string]$v6.Dhcp
        if($before -eq 'Enabled'){
            Set-NetIPInterface -InterfaceIndex $index -AddressFamily IPv6 -Dhcp Disabled
        }elseif($before -ne 'Disabled'){throw 'Unknown DHCP mode'}
        $after=Get-NetIPInterface -InterfaceIndex $index -AddressFamily IPv6
        if($after.Dhcp -ne 'Disabled'){throw 'DHCP IPv6 restoration unverified'}
        [pscustomobject]@{ObservedAtUtc=[datetime]::UtcNow.ToString('o');InterfaceIndex=$index;InterfaceGuid=$guid;Before=$before;After=[string]$after.Dhcp;Forwarding=[string]$after.Forwarding;Changed=($before -ne [string]$after.Dhcp)}
    }
} | Select-Object * -ExcludeProperty PSComputerName,RunspaceId,PSShowComputerName
