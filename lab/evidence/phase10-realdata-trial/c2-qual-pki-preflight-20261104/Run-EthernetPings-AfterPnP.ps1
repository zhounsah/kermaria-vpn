$ErrorActionPreference='Stop'
$runs=@(
    [pscustomobject]@{Role='QUAL';VmId=[guid]'40900de7-8bf6-434e-8575-e626c52ecd14';Guest='KVP-P10-NDISQ1';Cred='KVPNDISQual.cred.xml';Source='198.19.10.1';Target='198.19.10.2';IfIndex=18;Mac='C6-6D-DD-FE-5A-FB'},
    [pscustomobject]@{Role='C2';VmId=[guid]'69cc8775-23ae-4651-90e7-1804cf8ad68b';Guest='KVP-P10D-C2';Cred='KVPC2Disposable.cred.xml';Source='198.19.10.2';Target='198.19.10.1';IfIndex=10;Mac='BA-E8-34-21-9C-57'}
)
$runs=@($runs[1],$runs[0])
$results=foreach($run in $runs){
    $cred=Import-Clixml (Join-Path $env:LOCALAPPDATA "KermariaVPN\$($run.Cred)")
    Invoke-Command -ComputerName 'KERMARIA-SRV-01.home.bzh' -ArgumentList $run,$cred -ScriptBlock {
        param($run,$cred)
        $vm=Get-VM -Id $run.VmId
        if($vm.State -ne 'Running'){throw 'VM not running'}
        Invoke-Command -VMId $vm.Id -Credential $cred -ArgumentList $run -ScriptBlock {
            param($run)
            $ErrorActionPreference='Stop'
            if($env:COMPUTERNAME -ne $run.Guest){throw 'Guest mismatch'}
            $svc=Get-CimInstance Win32_Service -Filter "Name='KermariaVpnLabAgent'"
            $nic=Get-NetAdapter -InterfaceIndex $run.IfIndex
            $ip=Get-NetIPAddress -InterfaceIndex $run.IfIndex -IPAddress $run.Source -AddressFamily IPv4
            if($svc.State -ne 'Running' -or $nic.Status -ne 'Up' -or $nic.MacAddress -ne $run.Mac -or $ip.AddressState -ne 'Preferred'){throw 'Data path preflight failed'}
            $out=@(ping.exe -S $run.Source -n 2 -w 1500 $run.Target 2>&1)
            $code=$LASTEXITCODE
            $neighbors=@(Get-NetNeighbor -InterfaceIndex $run.IfIndex -AddressFamily IPv4 | Where-Object IPAddress -eq $run.Target | Select-Object IPAddress,LinkLayerAddress,State,InterfaceIndex)
            [pscustomobject]@{Utc=[DateTime]::UtcNow.ToString('o');Role=$run.Role;Guest=$env:COMPUTERNAME;Source=$run.Source;Target=$run.Target;PingCode=$code;PingOutput=$out;Neighbors=$neighbors;Miniport=($nic|Select-Object Name,ifIndex,MacAddress,Status)}
        }
    }
}
$results|ConvertTo-Json -Depth 7|Set-Content -LiteralPath (Join-Path $PSScriptRoot 'ethernet-pings-after-pnp.json') -Encoding utf8
$results|ConvertTo-Json -Depth 7
