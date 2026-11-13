param([Parameter(Mandatory)][pscredential]$GuestCredential,[Parameter(Mandatory)][guid]$VmId)
$ErrorActionPreference='Stop'
Invoke-Command -ComputerName KERMARIA-SRV-01.home.bzh -ArgumentList $VmId,$GuestCredential -ScriptBlock {
    param($id,$credential)
    Invoke-Command -VMId $id -Credential $credential -ScriptBlock {
        $root=Join-Path $env:LOCALAPPDATA 'KvpOpenVpnNative20261106'
        $lines=[IO.File]::ReadAllLines((Join-Path $root 'runtime.log'))
        $markers=@('Initialization Sequence Completed','Control Channel: TLSv1.3','TUN subnet mode','DHCP IP/netmask','Inactivity timeout','SIGTERM','WARNING:','ERROR:')
        $timeline=@(foreach($line in $lines){foreach($marker in $markers){if($line.Contains($marker)){
            [pscustomobject]@{Timestamp=$line.Substring(0,[Math]::Min(19,$line.Length));Marker=$marker}
        }}})
        $dhcp=@($lines | Where-Object {$_ -match 'DHCP|IP address|Inactivity timeout'} | ForEach-Object {
            $_ -replace '\{[0-9A-Fa-f-]{36}\}','[TAP-GUID]' -replace '[A-Za-z]:\\[^ ]+','[path]'
        })
        [pscustomobject]@{Timeline=$timeline;DhcpDiagnostics=$dhcp}
    }
} | Select-Object * -ExcludeProperty PSComputerName,RunspaceId,PSShowComputerName
