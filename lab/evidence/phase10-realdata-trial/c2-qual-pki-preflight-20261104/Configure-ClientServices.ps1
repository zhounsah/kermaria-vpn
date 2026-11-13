$ErrorActionPreference='Stop'
$roles=@(
    [pscustomobject]@{Role='QUAL';VmId=[guid]'40900de7-8bf6-434e-8575-e626c52ecd14';Guest='KVP-P10-NDISQ1';Cred='KVPNDISQual.cred.xml';LocalIP='198.18.10.3';RemoteIP='198.18.10.1';Luid='1689399699963904';Instance='5602102EBEBEE0BF45A6B48C481CCEEA';Mac='C66DDDFE5AFB';Port='1';CertHash='004748F7BA2A651D50F6B371141F2A206A2877BACFF4DD5F8CE6B30AD98F0F0D'},
    [pscustomobject]@{Role='C2';VmId=[guid]'69cc8775-23ae-4651-90e7-1804cf8ad68b';Guest='KVP-P10D-C2';Cred='KVPC2Disposable.cred.xml';LocalIP='198.18.20.3';RemoteIP='198.18.20.1';Luid='1689399649632256';Instance='5C2C53D45D95464DE1D8BABEDDF432E9';Mac='BAE834219C57';Port='2';CertHash='1F853A33624DC53659A114BC024E359C013D3C9DF761C2997E3F51F32D4CA5C3'}
)
$results=foreach($role in $roles){
    $cred=Import-Clixml -LiteralPath (Join-Path $env:LOCALAPPDATA "KermariaVPN\$($role.Cred)")
    Invoke-Command -ComputerName 'KERMARIA-SRV-01.home.bzh' -ArgumentList $role,$cred -ScriptBlock {
        param($role,$cred)
        $vm=Get-VM -Id $role.VmId
        if($vm.State -ne 'Running'){throw 'VM state mismatch'}
        Invoke-Command -VMId $vm.Id -Credential $cred -ArgumentList $role -ScriptBlock {
            param($role)
            $ErrorActionPreference='Stop'
            if($env:COMPUTERNAME -ne $role.Guest){throw 'Guest identity mismatch'}
            $name='KermariaVpnLabAgent'
            $root='C:\LAB_ONLY\KVP-AGENT-p10c2-20261104-1351'
            $exe=Join-Path $root 'package\Kermaria.Agent.exe'
            $path='"'+$exe+'" --service-lab'
            if((Get-FileHash $exe -Algorithm SHA256).Hash -ne '914E4D93B6BF7B3987BF3296C322CAEC9C86315ADCA5DAAE5A00430256E74175'){throw 'Agent hash mismatch'}
            if((Get-AuthenticodeSignature (Join-Path $root 'package\msquic.dll')).Status -ne 'Valid'){throw 'MsQuic signature invalid'}
            $nic=@(Get-NetAdapter | Where-Object { $_.MacAddress.Replace('-','') -eq $role.Mac })
            if($nic.Count -ne 1 -or $nic[0].InterfaceDescription -notlike '*Kermaria*'){throw 'Miniport mismatch'}
            $sha=[Security.Cryptography.SHA256]::Create()
            try{
                $ca=@(Get-ChildItem Cert:\LocalMachine\Root | Where-Object { [BitConverter]::ToString($sha.ComputeHash($_.RawData)).Replace('-','') -eq '6561C42A1F44D409559F71700F4132D88381E21C58C0969A526C3E0982C97E0B' })
                $client=@(Get-ChildItem Cert:\LocalMachine\My | Where-Object { [BitConverter]::ToString($sha.ComputeHash($_.RawData)).Replace('-','') -eq $role.CertHash -and $_.HasPrivateKey })
            } finally {$sha.Dispose()}
            if($ca.Count -ne 1 -or $client.Count -ne 1){throw 'Client identity missing'}
            if($role.Role -eq 'QUAL'){
                $svc=Get-CimInstance Win32_Service -Filter "Name='$name'"
                if($svc.State -ne 'Stopped' -or $svc.StartMode -ne 'Manual' -or $svc.StartName -ne 'LocalSystem'){throw 'QUAL service baseline mismatch'}
                if($svc.PathName -eq '"C:\Program Files\KermariaVpnLabAgent\Kermaria.Agent.exe" --service-lab'){
                    if((Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$name" -Name Environment -ErrorAction SilentlyContinue).Environment){throw 'QUAL service environment present'}
                    $out=& sc.exe config $name binPath= $path
                    if($LASTEXITCODE -ne 0){throw "SC config failed: $out"}
                } elseif($svc.PathName -ne "$exe --service-lab") {throw 'QUAL service path unexpected'}
            } else {
                if(Get-Service $name -ErrorAction SilentlyContinue){throw 'C2 service already exists'}
                New-Service -Name $name -BinaryPathName $path -DisplayName 'Kermaria VPN LAB_ONLY Agent' -StartupType Manual | Out-Null
                $out=& sc.exe sidtype $name unrestricted
                if($LASTEXITCODE -ne 0){throw "SC sidtype failed: $out"}
            }
            $values=@(
                'KVPN_LAB_SESSION_ENABLED=LAB_ONLY',
                'KVPN_LAB_SESSION_ACTIVE_TRIAL=LAB_ONLY',
                "KVPN_LAB_SESSION_LOCAL_IP=$($role.LocalIP)",
                "KVPN_LAB_SESSION_REMOTE_IP=$($role.RemoteIP)",
                'KVPN_LAB_SESSION_REMOTE_PORT=4433',
                "KVPN_LAB_SESSION_LUID=$($role.Luid)",
                "KVPN_LAB_SESSION_INSTANCE_ID=$($role.Instance)",
                "KVPN_LAB_SESSION_MAC=$($role.Mac)",
                'KVPN_LAB_SESSION_ORGANIZATION=lab-org',
                'KVPN_LAB_SESSION_HUB=lab',
                "KVPN_LAB_SESSION_PORT=$($role.Port)",
                'KVPN_LAB_SESSION_VLAN=10',
                'KVPN_LAB_SESSION_SERVER_NAME=kvp-p10-server.lab.invalid',
                'KVPN_LAB_SESSION_ROOT_SHA256=6561C42A1F44D409559F71700F4132D88381E21C58C0969A526C3E0982C97E0B',
                "KVPN_LAB_SESSION_CLIENT_SHA256=$($role.CertHash)"
            )
            New-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$name" -Name Environment -PropertyType MultiString -Value $values -Force | Out-Null
            $svc=Get-CimInstance Win32_Service -Filter "Name='$name'"
            $actual=(Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$name" -Name Environment).Environment
            if($svc.PathName -notin @($path,"$exe --service-lab") -or $svc.State -ne 'Stopped' -or $svc.StartMode -ne 'Manual' -or $svc.StartName -ne 'LocalSystem' -or @($actual).Count -ne 15 -or @(Compare-Object $values $actual).Count){throw 'Configured service mismatch'}
            [pscustomobject]@{Utc=[DateTime]::UtcNow.ToString('o');Role=$role.Role;Guest=$env:COMPUTERNAME;Service=($svc|Select-Object Name,State,StartMode,StartName,PathName);SID=(sc.exe qsidtype $name);Environment=$actual;ExeHash=(Get-FileHash $exe -Algorithm SHA256).Hash}
        }
    }
}
$results|ConvertTo-Json -Depth 6|Set-Content -LiteralPath (Join-Path $PSScriptRoot 'client-services-configured.json') -Encoding utf8
$results|Select-Object Utc,Role,Guest,Service,SID,ExeHash|ConvertTo-Json -Depth 5
