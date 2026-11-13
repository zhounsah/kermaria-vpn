# Retour ciblé d'une adresse DHCP du nouveau banc Rust, jamais nettoyage historique.
[CmdletBinding()]
param([Parameter(Mandatory)][ValidateSet('LAB_ONLY')][string]$Scope,
      [Parameter(Mandatory)][pscredential]$ServerCredential,
      [Parameter(Mandatory)][string]$PreviousEvidence,
      [Parameter(Mandatory)][string]$AttemptEvidence)
$ErrorActionPreference='Stop'
$previous=Get-Content -LiteralPath $PreviousEvidence -Raw | ConvertFrom-Json
$attempt=Get-Content -LiteralPath $AttemptEvidence -Raw | ConvertFrom-Json
if($attempt.RunId -ne 'rust-tunnel-04'){throw 'Only the recorded new residual is authorized'}
$before=($previous.Teardown | Where-Object Side -eq 'server').Before
$expected=($attempt.Preflight | Where-Object Side -eq 'server').Guest.BaselineSha256
$sha=[Security.Cryptography.SHA256]::Create();try{$hash=([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($before)))).Replace('-','')}finally{$sha.Dispose()}
if($hash -ne $expected){throw 'Baseline proof mismatch'}
Invoke-Command -ComputerName KERMARIA-SRV-01.home.bzh -ArgumentList $ServerCredential,$before -ScriptBlock {
    param($credential,$before)
    $vm=Get-VM -Id c31f4734-7a60-4851-8925-a4c70175a0e1
    if($vm.State -ne 'Running' -or (Get-VMFirmware -VM $vm).SecureBoot -ne 'On'){throw 'VM state mismatch'}
    foreach($nic in @(Get-VMNetworkAdapter -VM $vm)){if((Get-VMSwitch -Id $nic.SwitchId).SwitchType -ne 'Private'){throw 'Private network required'}}
    if(-not(Get-VMSnapshot -VM $vm -Name KVP-OPENVPN-PRETUNNEL-20261106)){throw 'Rollback checkpoint absent'}
    Invoke-Command -VMId $vm.Id -Credential $credential -ArgumentList $before -ScriptBlock {
        param($before)
        $ErrorActionPreference='Stop'
        $tap=Get-NetAdapter -InterfaceIndex 14
        if($env:COMPUTERNAME -ne 'WIN-A23GHFAEL9P' -or $tap.InterfaceGuid -ne '{A0BBD388-0265-45B2-A8DA-2B2713CB8E20}' -or $tap.Status -ne 'Disconnected'){throw 'TAP identity/state mismatch'}
        if(@(Get-Process openvpn,kvp-openvpn-windows-tunnel-lab -ErrorAction SilentlyContinue).Count){throw 'Owned process remains'}
        $address=@(Get-NetIPAddress -InterfaceIndex 14 -IPAddress 10.253.125.1 -ErrorAction SilentlyContinue)
        if($address.Count -ne 1 -or $address[0].PrefixLength -ne 30 -or $address[0].PrefixOrigin -ne 'Dhcp'){throw 'Exact owned DHCP address not found'}
        if(@(Get-NetFirewallRule | Where-Object Name -like 'KvpRustTunnel-*').Count){throw 'Firewall residue needs separate ownership check'}
        # Seule l'adresse prouvée issue du grant du rôle serveur ; aucune route supprimée.
        $address[0] | Remove-NetIPAddress -Confirm:$false
        $old=$before | ConvertFrom-Json
        foreach($family in 'IPv4','IPv6'){
            $wanted=@($old.IpInterfaces | Where-Object {$_ -like "14|$family|*"})
            if($wanted.Count -ne 1){throw 'Ambiguous DHCP baseline'}
            $mode=$wanted[0].Split('|')[2]
            if([string](Get-NetIPInterface -InterfaceIndex 14 -AddressFamily $family).Dhcp -ne $mode){Set-NetIPInterface -InterfaceIndex 14 -AddressFamily $family -Dhcp $mode}
        }
        $root=Join-Path $env:LOCALAPPDATA 'KvpRustTunnel-rust-tunnel-04'
        if((Get-Item -LiteralPath $root).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Task directory replaced'}
        foreach($name in 'leaf.key','leaf.pem','lab.ovpn','issuer.pk8','grant.json','grant.sig','server-grant.json','server-grant.sig','wpf-grant.json','wpf-grant.sig'){$file=Join-Path $root $name;if(Test-Path -LiteralPath $file){Remove-Item -LiteralPath $file -Force}}
        # L'adresse APIPA peut réapparaître après la mise à jour DHCP.
        Start-Sleep -Seconds 3
        $after=[ordered]@{
            Adapters=@(Get-NetAdapter | Sort-Object InterfaceGuid | ForEach-Object {"$($_.InterfaceGuid)|$($_.ifIndex)|$($_.Status)"})
            Addresses=@(Get-NetIPAddress | Where-Object PrefixOrigin -ne 'WellKnown' | Sort-Object InterfaceIndex,IPAddress | ForEach-Object {"$($_.InterfaceIndex)|$($_.IPAddress)|$($_.PrefixLength)|$($_.PrefixOrigin)"})
            Routes=@(Get-NetRoute | Sort-Object InterfaceIndex,DestinationPrefix,NextHop | ForEach-Object {"$($_.InterfaceIndex)|$($_.DestinationPrefix)|$($_.NextHop)|$($_.RouteMetric)"})
            IpInterfaces=@(Get-NetIPInterface | Sort-Object InterfaceIndex,AddressFamily | ForEach-Object {"$($_.InterfaceIndex)|$($_.AddressFamily)|$($_.Dhcp)|$($_.Forwarding)|$($_.InterfaceMetric)"})
            Firewall=@(Get-NetFirewallRule | Sort-Object Name | ForEach-Object {"$($_.Name)|$($_.Enabled)|$($_.Action)|$($_.Direction)"})
            Services=@(Get-Service | Where-Object Name -match 'OpenVPN|Kermaria|Kvp' | Sort-Object Name | ForEach-Object {"$($_.Name)|$($_.Status)|$($_.StartType)"})
        } | ConvertTo-Json -Depth 5 -Compress
        [pscustomobject]@{Side='server';ObservedUtc=[datetime]::UtcNow.ToString('o');ExactAddressRemoved=$true;BaselineRestored=($before -ceq $after);Before=$before;After=$after;OpenVpnRemaining=@(Get-Process openvpn -ErrorAction SilentlyContinue).Count;PrivateKeyRemaining=Test-Path -LiteralPath (Join-Path $root 'leaf.key');IssuerKeyRemaining=Test-Path -LiteralPath (Join-Path $root 'issuer.pk8');SecureBoot=Confirm-SecureBootUEFI}
    }
} | Select-Object * -ExcludeProperty PSComputerName,RunspaceId,PSShowComputerName
