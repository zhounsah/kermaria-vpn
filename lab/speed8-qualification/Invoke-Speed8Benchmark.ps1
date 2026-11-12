[CmdletBinding()]
param([Parameter(Mandatory)][ValidateSet('Kermaria','WireGuard')][string]$Backend,
      [ValidateRange(1,5)][int]$Passes=3,[ValidateRange(3,15)][int]$Seconds=8)
$ErrorActionPreference='Stop'
if($env:COMPUTERNAME -ne 'KVP-SPEED8-CLI' -or [guid](Get-CimInstance Win32_ComputerSystemProduct).UUID -ne [guid]'ad8b4d49-9fc3-420a-885f-636d2980675c'){throw 'SPEED8_CLIENT_REQUIRED'}
$root='C:\LAB_ONLY\speed8-tunnel-20261112'
$exe=Join-Path $root 'iperf-3-22\iperf3.exe'
if((Get-FileHash $exe).Hash -ne 'BCAFBA4AFF825FA94685B6B3D049F8B1338C69E6DC1D06E6A00AC046191E4999' -or
   (Get-FileHash (Join-Path (Split-Path $exe) 'cygwin1.dll')).Hash -ne 'D66788FCE4EF1CE787FC1A83F2DD1E063E58BBF0D48AD93164EE195A983C035E'){throw 'IPERF_BINARY_MISMATCH'}
$source=Get-NetIPAddress -IPAddress '10.254.88.2' -AddressFamily IPv4 -ErrorAction Stop
$prefix=if($Backend -eq 'Kermaria'){30}else{32}
if(@($source).Count -ne 1 -or $source.PrefixLength -ne $prefix){throw 'TUNNEL_SOURCE_MISSING_OR_AMBIGUOUS'}
$adapter=Get-NetAdapter -InterfaceIndex $source.InterfaceIndex
if($Backend -eq 'Kermaria' -and $adapter.Name -ne 'Kermaria Speed8 L3'){throw 'NOT_KERMARIA_INTERFACE'}
if($Backend -eq 'WireGuard' -and ($adapter.Name -cnotmatch '^Kermaria VPN [a-f0-9]{32}$' -or
   [guid]($adapter.Name.Substring('Kermaria VPN '.Length)) -ne [guid]$adapter.InterfaceGuid -or
   @(Get-Process Speed8WireGuardCompare -ErrorAction SilentlyContinue).Count -ne 1)){throw 'NOT_OWNED_WIREGUARD_BENCH_INTERFACE'}
if(@(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue).Count -ne 0){throw 'UNEXPECTED_DEFAULT_ROUTE'}
$out=Join-Path $root ('bench-'+$Backend.ToLowerInvariant()+'-'+(Get-Date -Format yyyyMMdd-HHmmss))
New-Item -ItemType Directory -Path $out -ErrorAction Stop|Out-Null
$summaries=@()
foreach($pass in 1..$Passes){foreach($protocol in @('tcp','udp')){foreach($direction in @('forward','reverse')){
    if(!(Get-NetIPAddress -IPAddress '10.254.88.2' -ErrorAction SilentlyContinue)){throw 'TUNNEL_LOST'}
    $arguments=@('-c','10.254.88.1','-B','10.254.88.2','-p','18889','-t',"$Seconds",'-O','1','-J','--get-server-output')
    if($protocol -eq 'udp'){$arguments+=@('-u','-b','100M','-l','1200')}
    if($direction -eq 'reverse'){$arguments+='-R'}
    $name="$pass-$protocol-$direction"
    $before=@(Get-Process -Name Kermaria.Agent,Speed8WireGuardCompare -ErrorAction SilentlyContinue|Select-Object ProcessName,Id,CPU)
    $started=[DateTimeOffset]::UtcNow
    $process=Start-Process -FilePath $exe -ArgumentList $arguments -WindowStyle Hidden -PassThru -RedirectStandardOutput "$out/$name.json" -RedirectStandardError "$out/$name.err"
    $null=$process.Handle
    if(!$process.WaitForExit(($Seconds+20)*1000)){$process.Kill();throw 'IPERF_TIMEOUT'}
    $nativeExit=$process.ExitCode
    if($null -ne $nativeExit -and $nativeExit -ne 0){throw "IPERF_FAILED_$name"}
    $data=Get-Content "$out/$name.json" -Raw|ConvertFrom-Json
    if($data.error){throw "IPERF_REPORTED_ERROR_$name"}
    if(!$data.end -or @($data.start.connected).Count -eq 0){throw "IPERF_RESULT_INCOMPLETE_$name"}
    if(@($data.start.connected|Where-Object {$_.local_host -ne '10.254.88.2' -or $_.remote_host -ne '10.254.88.1'}).Count -ne 0){throw 'IPERF_OUTSIDE_TUNNEL'}
    $rx=$data.end.sum_received
    $tx=$data.end.sum_sent
    $udp=if($protocol -eq 'udp'){$data.end.sum}else{$null}
    $row=[ordered]@{backend=$Backend;pass=$pass;protocol=$protocol;direction=$direction;started=$started.ToString('O');ended=[DateTimeOffset]::UtcNow.ToString('O');mbps=if($rx){$rx.bits_per_second/1e6}else{$udp.bits_per_second/1e6};senderMbps=$tx.bits_per_second/1e6;jitterMs=$udp.jitter_ms;lostPercent=$udp.lost_percent;cpu=$data.end.cpu_utilization_percent;clientProcessesBefore=$before;clientProcessesAfter=@(Get-Process -Name Kermaria.Agent,Speed8WireGuardCompare -ErrorAction SilentlyContinue|Select-Object ProcessName,Id,CPU);arguments=$arguments;interfaceGuid=$adapter.InterfaceGuid.ToString();nativeExitCode=$nativeExit}
    $summaries+=[pscustomobject]$row
    $summaries|ConvertTo-Json -Depth 8|Set-Content "$out/summary.json" -Encoding UTF8
    [pscustomobject]$row
    Start-Sleep -Seconds 1
}}}
[pscustomobject]@{evidenceDirectory=$out;count=$summaries.Count}
