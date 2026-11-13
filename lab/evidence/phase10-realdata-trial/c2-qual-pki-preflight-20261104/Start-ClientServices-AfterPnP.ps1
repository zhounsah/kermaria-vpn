$ErrorActionPreference='Stop'
$roles=@(
    [pscustomobject]@{Role='C2';VmId=[guid]'69cc8775-23ae-4651-90e7-1804cf8ad68b';Guest='KVP-P10D-C2';Cred='KVPC2Disposable.cred.xml';Mac='BA-E8-34-21-9C-57';IfIndex=10},
    [pscustomobject]@{Role='QUAL';VmId=[guid]'40900de7-8bf6-434e-8575-e626c52ecd14';Guest='KVP-P10-NDISQ1';Cred='KVPNDISQual.cred.xml';Mac='C6-6D-DD-FE-5A-FB';IfIndex=18}
)
$relayCred=Import-Clixml (Join-Path $env:LOCALAPPDATA 'KermariaVPN\KVPP10Server.cred.xml')
$relay=Invoke-Command -ComputerName 'KERMARIA-SRV-01.home.bzh' -ArgumentList $relayCred -ScriptBlock {
    param($cred)
    Invoke-Command -VMId ([guid]'c31f4734-7a60-4851-8925-a4c70175a0e1') -Credential $cred -ScriptBlock {
        [pscustomobject]@{Processes=@(Get-CimInstance Win32_Process | Where-Object ProcessId -in @(4364,4768) | Select-Object ProcessId,ExecutablePath);UDP=@(Get-NetUDPEndpoint -LocalPort 4433 | Select-Object LocalAddress,OwningProcess);TCP=@(Get-NetTCPConnection -LocalPort 18080 -State Listen | Select-Object LocalAddress,OwningProcess)}
    }
}
if(@($relay.Processes).Count -ne 2 -or @($relay.UDP).Count -ne 2 -or @($relay.TCP).Count -ne 2){throw 'Relay not ready'}
$results=foreach($role in $roles){
    $cred=Import-Clixml (Join-Path $env:LOCALAPPDATA "KermariaVPN\$($role.Cred)")
    Invoke-Command -ComputerName 'KERMARIA-SRV-01.home.bzh' -ArgumentList $cred,$role -ScriptBlock {
        param($cred,$role)
        $vm=Get-VM -Id $role.VmId
        if($vm.State -ne 'Running'){throw 'VM not running'}
        Invoke-Command -VMId $vm.Id -Credential $cred -ArgumentList $role -ScriptBlock {
            param($role)
            $ErrorActionPreference='Stop'
            if($env:COMPUTERNAME -ne $role.Guest){throw 'Guest mismatch'}
            $svc=Get-CimInstance Win32_Service -Filter "Name='KermariaVpnLabAgent'"
            $nic=Get-NetAdapter -InterfaceIndex $role.IfIndex
            if($svc.State -ne 'Stopped' -or $svc.StartMode -ne 'Manual' -or $svc.StartName -ne 'LocalSystem' -or $nic.MacAddress -ne $role.Mac){throw 'Client service or miniport preflight failed'}
            $envValues=(Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\KermariaVpnLabAgent' -Name Environment).Environment
            if('KVPN_LAB_SESSION_ACTIVE_TRIAL=LAB_ONLY' -notin @($envValues)){throw 'Active trial not configured'}
            $before=Get-WinEvent -LogName Application -MaxEvents 1 -ErrorAction SilentlyContinue
            $out=& sc.exe start KermariaVpnLabAgent 2>&1
            $code=$LASTEXITCODE
            Start-Sleep -Seconds 4
            $after=Get-CimInstance Win32_Service -Filter "Name='KermariaVpnLabAgent'"
            $link=Get-NetAdapter -InterfaceIndex $role.IfIndex
            [pscustomobject]@{Utc=[DateTime]::UtcNow.ToString('o');Role=$role.Role;Guest=$env:COMPUTERNAME;ScCode=$code;ScOutput=@($out);BeforeApplicationRecordId=$before.RecordId;Service=($after|Select-Object State,ProcessId,PathName);Miniport=($link|Select-Object Name,ifIndex,MacAddress,Status)}
        }
    }
}
$results|ConvertTo-Json -Depth 7|Set-Content -LiteralPath (Join-Path $PSScriptRoot 'client-services-start-after-pnp.json') -Encoding utf8
$results|ConvertTo-Json -Depth 7
