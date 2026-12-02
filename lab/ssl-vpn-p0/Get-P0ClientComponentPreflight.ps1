[CmdletBinding()]
param([Parameter(Mandatory)][string]$EvidenceDirectory)
$ErrorActionPreference='Stop'
$output=Join-Path $EvidenceDirectory 'password-reconnect-component-preflight.json'
if (Test-Path -LiteralPath $output) { throw 'Preuve de prévol déjà présente.' }
$guest=Join-Path $PSScriptRoot 'Invoke-P0Guest.ps1'
$result=& $guest -Role Client -EvidenceDirectory '.tmp/ssl-lead/receipts' -ScriptBlock {
    $ErrorActionPreference='Stop'
    $names=@('KermariaVpnClientService','KermariaVpnClientPolicy','KermariaVpnClientTrayManager','KermariaVpnClientTunnel','KermariaVpnClientUpdater')
    $services=foreach($name in $names) {
        $cim=@(Get-CimInstance Win32_Service -Filter "Name='$name'")
        if($cim.Count -ne 1){throw "Service attendu absent ou ambigu: $name"}
        $svc=Get-Service -Name $name
        $sd=@(& sc.exe sdshow $name); if($LASTEXITCODE -ne 0){throw "SDDL indisponible: $name"}
        $sidtype=@(& sc.exe qsidtype $name); if($LASTEXITCODE -ne 0){throw "SID de service indisponible: $name"}
        [pscustomobject]@{name=$name;state=$cim[0].State;startMode=$cim[0].StartMode;startName=$cim[0].StartName;path=$cim[0].PathName;pid=$cim[0].ProcessId;
            dependsOn=@($svc.ServicesDependedOn | ForEach-Object Name);dependents=@($svc.DependentServices | ForEach-Object Name);sddl=$sd;sidType=$sidtype}
    }
    $base='C:\Program Files\Kermaria VPN\Client'; $target=Join-Path $base 'service'
    foreach($path in @($base,$target)) {
        $item=Get-Item -LiteralPath $path
        if (-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {throw 'Chemin installation redirigé.'}
    }
    $targetAcl=Get-Acl -LiteralPath $target
    $entries=@(Get-ChildItem -LiteralPath $target -Recurse -Force)
    if(@($entries | Where-Object { $_.Attributes -band [IO.FileAttributes]::ReparsePoint }).Count){throw 'Fichier ou répertoire du service redirigé.'}
    $files=@($entries | Where-Object { -not $_.PSIsContainer } | Sort-Object FullName | ForEach-Object {
        [pscustomobject]@{path=$_.FullName.Substring($target.Length+1).Replace('\','/');bytes=$_.Length;sha256=(Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash}
    })
    if($files.Count -gt 1024){throw 'Inventaire du service trop volumineux.'}
    $images=@('service\Kermaria.Agent.exe','service\Kermaria.Agent.dll','Kermaria.ServiceHost.exe','Kermaria.ServiceHost.dll') | ForEach-Object {
        $path=Join-Path $base $_
        if(Test-Path -LiteralPath $path -PathType Leaf){$sig=Get-AuthenticodeSignature -LiteralPath $path;[pscustomobject]@{relative=$_;sha256=(Get-FileHash $path).Hash;signature=$sig.Status.ToString();signer=if($sig.SignerCertificate){$sig.SignerCertificate.Thumbprint}else{$null}}}
    }
    $journal='C:\Kermaria-P0-Staging\tap-release-no-relay.jsonl'
    $marker=if(Test-Path -LiteralPath $journal -PathType Leaf){
        $lines=@(Get-Content -LiteralPath $journal | ForEach-Object {$_ | ConvertFrom-Json})
        [pscustomobject]@{exists=$true;sha256=(Get-FileHash -LiteralPath $journal).Hash;lastStage=$lines[-1].stage;uncertain=$lines[-1].detail.uncertain}
    }else{[pscustomobject]@{exists=$false}}
    $id=[guid]'699625ba-fa19-4967-a855-582999631d22'
    $tap=@(Get-NetAdapter -IncludeHidden | Where-Object { [guid]$_.InterfaceGuid -eq $id })
    if($tap.Count -ne 1){throw 'TAP ambigu.'}
    $runtime=Join-Path $env:ProgramData 'KermariaVPN\Client\service-runtime.json'
    $runtimeState=if(Test-Path -LiteralPath $runtime -PathType Leaf){
        $p=Get-Content -LiteralPath $runtime -Raw | ConvertFrom-Json
        [pscustomobject]@{exists=$true;sha256=(Get-FileHash -LiteralPath $runtime).Hash;reconnect=$p.reconnect;maximumRetries=$p.maximumRetries;schema=$p.schema}
    }else{[pscustomobject]@{exists=$false}}
    [pscustomobject]@{computer=$env:COMPUTERNAME;utc=[DateTimeOffset]::UtcNow.ToString('o');services=@($services);serviceDirectory=$target;
        serviceAcl=$targetAcl.Sddl;serviceOwner=$targetAcl.GetOwner([Security.Principal.SecurityIdentifier]).Value;files=$files;images=@($images);
        tap=$tap[0] | Select-Object Name,InterfaceGuid,InterfaceIndex,Status,MacAddress;
        tapAddresses=@(Get-NetIPAddress -InterfaceIndex $tap[0].ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object IPAddress,PrefixLength,PrefixOrigin);
        tapDns=@((Get-DnsClientServerAddress -InterfaceIndex $tap[0].ifIndex -AddressFamily IPv4).ServerAddresses);
        tapRoutes=@(Get-NetRoute -InterfaceIndex $tap[0].ifIndex -AddressFamily IPv4 | Select-Object DestinationPrefix,NextHop,Protocol);
        probeProcesses=@(Get-CimInstance Win32_Process -Filter "Name LIKE 'TapReleaseProbe%'" | Select-Object Name,ProcessId,ExecutablePath);
        probeJournal=$marker;runtime=$runtimeState}
}
$result | ConvertTo-Json -Depth 15 | Set-Content -LiteralPath $output -Encoding utf8
[pscustomobject]@{computer=$result.computer;utc=$result.utc;services=@($result.services | Select-Object name,state,startMode,startName,path,dependsOn,dependents);files=@($result.files).Count;tap=$result.tap;probeProcesses=@($result.probeProcesses).Count;probeJournal=$result.probeJournal;runtime=$result.runtime;proof=$output} | ConvertTo-Json -Depth 8
