# LAB_ONLY : lecture seule des deux VM DEV exactes, sans export de secret.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('LAB_ONLY')][string]$Scope,
    [Parameter(Mandatory)][pscredential]$WpfCredential,
    [Parameter(Mandatory)][pscredential]$ServerCredential
)
$ErrorActionPreference='Stop'
Invoke-Command -ComputerName KERMARIA-SRV-01.home.bzh -ArgumentList $WpfCredential,$ServerCredential -ScriptBlock {
    param($wc,$sc)
    $ErrorActionPreference='Stop'
    foreach($side in 'server','wpf'){
        $id=if($side -eq 'server'){'c31f4734-7a60-4851-8925-a4c70175a0e1'}else{'f3449f28-bf6d-44e1-9041-d376dcfae087'}
        $name=if($side -eq 'server'){'KVP-P10-SERVER'}else{'KVP-P10-WPF-NATIVE-20261105'}
        $vm=Get-VM -Id $id
        if($vm.Name -ne $name -or $vm.State -ne 'Running'){throw 'VM identity/state mismatch'}
        $switches=@(Get-VMNetworkAdapter -VM $vm | ForEach-Object {Get-VMSwitch -Id $_.SwitchId})
        if(@($switches | Where-Object SwitchType -ne 'Private').Count){throw 'Private isolation lost'}
        $cred=if($side -eq 'server'){$sc}else{$wc}
        $guest=Invoke-Command -VMId $vm.Id -Credential $cred -ArgumentList $side -ScriptBlock {
            param($side)
            $ErrorActionPreference='Stop'
            $guid=if($side -eq 'server'){'{A0BBD388-0265-45B2-A8DA-2B2713CB8E20}'}else{'{83DA4E99-0737-40EE-82A6-44F0DCBE4F7F}'}
            $expectedComputer=if($side -eq 'server'){'WIN-A23GHFAEL9P'}else{'KVP-P10-WPF-05'}
            if($env:COMPUTERNAME -ne $expectedComputer){throw 'Guest identity mismatch'}
            $tap=@(Get-NetAdapter | Where-Object InterfaceGuid -eq $guid)
            if($tap.Count -ne 1){throw 'TAP identity ambiguous'}
            $state=Join-Path $env:LOCALAPPDATA 'KvpOpenVpnPolicyState'
            $bitLocker=try{@(Get-CimInstance -Namespace root/cimv2/security/MicrosoftVolumeEncryption -ClassName Win32_EncryptableVolume -ErrorAction Stop | Select-Object DriveLetter,ProtectionStatus,ConversionStatus)}catch{'Unknown'}
            [pscustomobject]@{
                Computer=$env:COMPUTERNAME;Utc=[datetime]::UtcNow.ToString('o');SecureBoot=Confirm-SecureBootUEFI
                BitLocker=$bitLocker
                TapGuid=[string]$tap[0].InterfaceGuid;TapStatus=[string]$tap[0].Status
                OpenVpnRemaining=@(Get-Process openvpn -ErrorAction SilentlyContinue).Count
                ActiveMarkerRemaining=Test-Path -LiteralPath (Join-Path $state 'active')
                JournalPresent=Test-Path -LiteralPath (Join-Path $state 'revisions')
                JournalSecretPresent=Test-Path -LiteralPath (Join-Path $state 'journal.secret')
                CampaignFirewallRules=@(Get-NetFirewallRule | Where-Object Name -like 'KvpRustTunnel-*').Count
                TunnelAddresses=@(Get-NetIPAddress | Where-Object IPAddress -like '10.253.125.*').Count
                TunnelRoutes=@(Get-NetRoute | Where-Object DestinationPrefix -like '10.253.125.*').Count
                DefaultRoutes=@(Get-NetRoute | Where-Object DestinationPrefix -in @('0.0.0.0/0','::/0')).Count
                ForwardingInterfaces=@(Get-NetIPInterface | Where-Object Forwarding -eq 'Enabled').Count
            }
        }
        [pscustomobject]@{Side=$side;VmId=$id;PrivateSwitches=@($switches | ForEach-Object {[string]$_.Id});Guest=$guest;ProductConnected=$false}
    }
} | Select-Object * -ExcludeProperty PSComputerName,RunspaceId,PSShowComputerName
