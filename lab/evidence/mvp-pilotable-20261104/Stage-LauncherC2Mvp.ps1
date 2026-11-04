$ErrorActionPreference='Stop'
$source=Join-Path $env:LOCALAPPDATA 'KermariaVPN\BuildRuns\mvp-pilot-20261104\launcher-publish'
$names=@('InteractiveLaunchLab.exe','InteractiveLaunchLab.dll','InteractiveLaunchLab.deps.json','InteractiveLaunchLab.runtimeconfig.json')
$rows=@(foreach($name in $names){$p=Join-Path $source $name;[pscustomobject]@{Name=$name;Bytes=(Get-Item $p).Length;SHA256=(Get-FileHash $p -Algorithm SHA256).Hash}})
$cred=Import-Clixml -LiteralPath (Join-Path $env:LOCALAPPDATA 'KermariaVPN\KVPC2Disposable.cred.xml')
$stage='F:\KVP-LAUNCHER-mvp-20261104-1615-C2-STAGE'
$guest='C:\LAB_ONLY\KVP-PILOTCLI-mvp-20261104-1615\package'
$hostSession=New-PSSession -ComputerName 'KERMARIA-SRV-01.home.bzh'
try {
    Invoke-Command -Session $hostSession -ArgumentList $stage -ScriptBlock {param($stage) $vm=Get-VM -Id ([guid]'69cc8775-23ae-4651-90e7-1804cf8ad68b');if($vm.Name -ne 'KVP-P10D-C2-DISPOSABLE-20261104' -or $vm.State -ne 'Running' -or (Test-Path $stage)){throw 'VM/stage mismatch'}[IO.Directory]::CreateDirectory($stage)|Out-Null}
    foreach($name in $names){Copy-Item -LiteralPath (Join-Path $source $name) -Destination ([IO.Path]::Combine($stage,$name)) -ToSession $hostSession -ErrorAction Stop}
    $result=Invoke-Command -Session $hostSession -ArgumentList $cred,$stage,$guest,$rows -ScriptBlock {
        param($cred,$stage,$guest,$rows)
        foreach($row in $rows){if((Get-FileHash (Join-Path $stage $row.Name) -Algorithm SHA256).Hash -ne $row.SHA256){throw 'Host launcher hash mismatch'}}
        $vm=Get-VM -Id ([guid]'69cc8775-23ae-4651-90e7-1804cf8ad68b')
        if($vm.Name -ne 'KVP-P10D-C2-DISPOSABLE-20261104' -or @((Get-VMNetworkAdapter -VM $vm)|Where-Object SwitchId -eq ([guid]'f0e42b40-096d-4807-aa63-e3dc077f5a96')).Count -ne 1){throw 'VM isolation mismatch'}
        $session=New-PSSession -VMId $vm.Id -Credential $cred
        try {
            Invoke-Command -Session $session -ArgumentList $guest,$rows -ScriptBlock {
                param($guest,$rows)
                if($env:COMPUTERNAME -ne 'KVP-P10D-C2' -or (Get-Service KermariaVpnLabAgent).Status -ne 'Running' -or @($rows|Where-Object {Test-Path (Join-Path $guest $_.Name)}).Count){throw 'Guest/service/target mismatch'}
            }
            foreach($row in $rows){Copy-Item -LiteralPath (Join-Path $stage $row.Name) -Destination (Join-Path $guest $row.Name) -ToSession $session -ErrorAction Stop}
            Invoke-Command -Session $session -ArgumentList $guest,$rows -ScriptBlock {
                param($guest,$rows)
                foreach($row in $rows){$p=Join-Path $guest $row.Name;if((Get-Item $p).Length -ne $row.Bytes -or (Get-FileHash $p -Algorithm SHA256).Hash -ne $row.SHA256){throw 'Guest launcher hash mismatch'}}
                [pscustomobject]@{Utc=[DateTime]::UtcNow.ToString('o');Guest=$env:COMPUTERNAME;Path=$guest;FilesVerified=@($rows).Count;LauncherExeHash=(Get-FileHash (Join-Path $guest 'InteractiveLaunchLab.exe') -Algorithm SHA256).Hash;Service=(Get-Service KermariaVpnLabAgent).Status.ToString()}
            }
        }finally{Remove-PSSession $session}
    }
    $result|ConvertTo-Json -Depth 5|Set-Content -LiteralPath (Join-Path $PSScriptRoot 'launcher-C2-stage-mvp.json') -Encoding utf8
    $result|ConvertTo-Json -Depth 4
}finally{Remove-PSSession $hostSession}
