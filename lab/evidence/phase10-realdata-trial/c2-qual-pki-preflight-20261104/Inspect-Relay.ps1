$ErrorActionPreference = 'Stop'
$credential = Import-Clixml -LiteralPath (Join-Path $env:LOCALAPPDATA 'KermariaVPN\KVPP10Server.cred.xml')
$result = Invoke-Command -ComputerName 'KERMARIA-SRV-01.home.bzh' -ArgumentList $credential -ScriptBlock {
    param($credential)
    $names = @('KVP-P10-SERVER','KVP-P10-NDIS-QUAL-01','KVP-P10D-C2-DISPOSABLE-20261104')
    $vms = foreach ($name in $names) {
        $vm = Get-VM -Name $name -ErrorAction Stop
        [pscustomobject]@{Name=$vm.Name; Id=$vm.Id; State=$vm.State.ToString(); Adapters=@(Get-VMNetworkAdapter -VM $vm | Select-Object Name,MacAddress,SwitchName)}
    }
    $switches = @(Get-VMSwitch | Where-Object Name -in @('vSwitch-KVP-P10-NDIS-TEST','vSwitch-KVP-P10-B') | ForEach-Object { [pscustomobject]@{Name=$_.Name; Id=$_.Id; SwitchType=$_.SwitchType.ToString()} })
    $server = Get-VM -Name 'KVP-P10-SERVER'
    if ($server.Id -ne [guid]'c31f4734-7a60-4851-8925-a4c70175a0e1') { throw 'Identité relais inattendue.' }
    $guest = Invoke-Command -VMId $server.Id -Credential $credential -ScriptBlock {
        $paths = @(Get-ChildItem -LiteralPath 'C:\LAB_ONLY\KVP-P10D-REPRISE-20261104-0640' -Filter '*.exe' -File -Recurse -ErrorAction SilentlyContinue | Where-Object Name -in @('kvp-server-lab.exe','kvp-crl-host-lab.exe') | Select-Object -ExpandProperty FullName)
        [pscustomobject]@{
            Utc=(Get-Date).ToUniversalTime().ToString('o')
            Addresses=@(Get-NetIPAddress -AddressFamily IPv4 | Select-Object InterfaceAlias,IPAddress,PrefixLength)
            Routes=@(Get-NetRoute -AddressFamily IPv4 | Select-Object DestinationPrefix,NextHop,InterfaceAlias,RouteMetric)
            Forwarding=@(Get-NetIPInterface | ForEach-Object { [pscustomobject]@{InterfaceAlias=$_.InterfaceAlias; AddressFamily=$_.AddressFamily.ToString(); Forwarding=$_.Forwarding.ToString()} })
            Processes=@(Get-Process | Where-Object { $_.ProcessName -match 'kvp|kermaria' } | Select-Object Id,ProcessName,Path)
            Udp4433=@(Get-NetUDPEndpoint | Where-Object LocalPort -eq 4433 | Select-Object LocalAddress,LocalPort,OwningProcess)
            Tcp18080=@(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Where-Object LocalPort -eq 18080 | Select-Object LocalAddress,LocalPort,OwningProcess)
            Artifacts=@(foreach($path in $paths) { if(Test-Path -LiteralPath $path) { [pscustomobject]@{Path=$path; SHA256=(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash} } })
        }
    }
    [pscustomobject]@{Utc=(Get-Date).ToUniversalTime().ToString('o'); VMs=@($vms); Switches=$switches; Relay=$guest}
}
$result | ConvertTo-Json -Depth 8
