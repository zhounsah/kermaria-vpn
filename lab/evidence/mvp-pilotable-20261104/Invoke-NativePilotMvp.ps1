param(
    [Parameter(Mandatory=$true)][ValidateSet('QUAL','C2')][string]$Role,
    [Parameter(Mandatory=$true)][ValidateSet('list','status','connect','disconnect')][string]$Operation,
    [string]$ProfileId,
    [string]$SessionId,
    [ValidateSet('initial','scm')][string]$ClientVariant='initial',
    [Parameter(Mandatory=$true)][ValidatePattern('^[A-Za-z0-9_-]{1,32}$')][string]$RunTag
)
$ErrorActionPreference='Stop'
if($Operation -in @('connect','disconnect') -and $ProfileId -notmatch '^[A-Za-z0-9_-]{1,64}$'){throw 'Invalid profile ID'}
if($ClientVariant -eq 'scm' -and $Role -ne 'C2'){throw 'SCM identity client is staged only on C2'}
$parsedSession=[guid]::Empty
if($Operation -eq 'disconnect' -and -not [guid]::TryParse($SessionId,[ref]$parsedSession)){throw 'Invalid session ID'}
$cfg=if($Role -eq 'QUAL'){
    [pscustomobject]@{VmId=[guid]'40900de7-8bf6-434e-8575-e626c52ecd14';VmName='KVP-P10-NDIS-QUAL-01';Guest='KVP-P10-NDISQ1';Cred='KVPNDISQual.cred.xml';Switch=[guid]'b1d46dbf-e293-474a-a455-07abfa885d3d';Sid='S-1-5-21-970465483-1468859008-545827334-1001';SysHash='178BFB042BEDAF3BC8A8947DDFAC767A264BE54FAB8B73A68FB0E4CC683C5D7E'}
}else{
    [pscustomobject]@{VmId=[guid]'69cc8775-23ae-4651-90e7-1804cf8ad68b';VmName='KVP-P10D-C2-DISPOSABLE-20261104';Guest='KVP-P10D-C2';Cred='KVPC2Disposable.cred.xml';Switch=[guid]'f0e42b40-096d-4807-aa63-e3dc077f5a96';Sid='S-1-5-21-67227021-2980848525-1770505443-1000';SysHash='99BA3F191D22E902A649D56FBB47F3EB6626CA6337A6B91FEC60513BCC97E267'}
}
$cred=Import-Clixml -LiteralPath (Join-Path $env:LOCALAPPDATA ('KermariaVPN\'+$cfg.Cred))
$result=Invoke-Command -ComputerName 'KERMARIA-SRV-01.home.bzh' -ArgumentList $cred,$cfg,$Role,$Operation,$ProfileId,$SessionId,$ClientVariant -ScriptBlock {
    param($cred,$cfg,$role,$operation,$profileId,$sessionId,$clientVariant)
    $vm=Get-VM -Id $cfg.VmId
    if($vm.Name -ne $cfg.VmName -or $vm.State -ne 'Running' -or @((Get-VMNetworkAdapter -VM $vm)|Where-Object SwitchId -eq $cfg.Switch).Count -ne 1){throw 'VM/switch mismatch'}
    Invoke-Command -VMId $vm.Id -Credential $cred -ArgumentList $cfg,$role,$operation,$profileId,$sessionId,$clientVariant -ScriptBlock {
        param($cfg,$role,$operation,$profileId,$sessionId,$clientVariant)
        $ErrorActionPreference='Stop'
        if($env:COMPUTERNAME -ne $cfg.Guest -or (Get-Service KermariaVpnLabAgent).Status -ne 'Running'){throw 'Guest/service mismatch'}
        $exe=if($clientVariant -eq 'scm'){'C:\LAB_ONLY\KVP-PILOTCLI-mvp-20261104-1709\package\Kermaria.PilotCli.Lab.exe'}else{'C:\LAB_ONLY\KVP-PILOTCLI-mvp-20261104-1615\package\Kermaria.PilotCli.Lab.exe'}
        $expectedHash=if($clientVariant -eq 'scm'){'6A4592E05E244B2F80981FBFAB1516730EA8D5EFEAE8E28ABD6CD6BE18D03716'}else{'7CA64BF88AE2E5CD18AE638734793B9B757E29A2EC1A0FDD9FA383C914312712'}
        $driver=Get-CimInstance Win32_SystemDriver -Filter "Name='KermariaVpnLab'"
        if((Get-FileHash $exe -Algorithm SHA256).Hash -ne $expectedHash -or (Get-FileHash $driver.PathName -Algorithm SHA256).Hash -ne $cfg.SysHash){throw 'CLI/driver hash mismatch'}
        $arguments=@($operation)
        if($operation -in @('connect','disconnect')){$arguments+= $profileId}
        if($operation -eq 'disconnect'){$arguments+= $sessionId}
        $output=@(& $exe @arguments 2>&1)
        $code=$LASTEXITCODE
        $witness=($output -join "`n")|ConvertFrom-Json
        if($witness.computer -ne $cfg.Guest -or $witness.sid -ne $cfg.Sid -or $witness.interactive -ne $true -or $witness.operation -ne $operation){throw 'Witness identity mismatch'}
        [pscustomobject]@{Utc=[DateTime]::UtcNow.ToString('o');Role=$role;Guest=$env:COMPUTERNAME;ClientVariant=$clientVariant;ClientHash=$expectedHash;ExitCode=$code;Witness=$witness;DriverHash=(Get-FileHash $driver.PathName -Algorithm SHA256).Hash;Service=(Get-CimInstance Win32_Service -Filter "Name='KermariaVpnLabAgent'")|Select-Object Name,State,StartName,ProcessId;Miniport=@(Get-NetAdapter|Where-Object MacAddress -in @('C6-6D-DD-FE-5A-FB','BA-E8-34-21-9C-57')|Select-Object Name,Status,MacAddress,ifIndex);DefaultRoutes=@(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue|Select-Object DestinationPrefix,NextHop)}
    }
}
$path=Join-Path $PSScriptRoot "native-$Role-$Operation-$RunTag.json"
if(Test-Path $path){throw 'Evidence target already exists'}
$result|ConvertTo-Json -Depth 9|Set-Content -LiteralPath $path -Encoding utf8
$result|Select-Object Utc,Role,ExitCode,Witness,Service,Miniport,DefaultRoutes|ConvertTo-Json -Depth 8
