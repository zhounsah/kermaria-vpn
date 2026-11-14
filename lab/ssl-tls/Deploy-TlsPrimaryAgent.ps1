[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
$project='C:\Users\zhounsah\Documents\Dev\Kermaria VPN'
$workspace=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
$manifestSha=(Get-FileHash (Join-Path $workspace '.codex/certs90-agent/manifest.json')).Hash
$recipe={
    $root='C:\LAB_ONLY\certs90-g0-g8-20261114';$service='C:\Program Files\Kermaria VPN\service';$backup="$root\agent-before"
    $payload='C:\LAB_ONLY\speed8-tunnel-20261112\certs90-agent-20261114';$profile='C:\ProgramData\KermariaVpnL3Active\profiles.json'
    foreach($path in @($root,$service,$backup,$payload)){if([IO.Path]::GetFullPath($path) -cne $path){throw 'NON_CANONICAL_AGENT_TARGET'};if((Test-Path $path) -and ((Get-Item $path).Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'REPARSE_AGENT_TARGET'}}
    if((Test-Path $backup) -or (Test-Path "$root\agent-failed")){throw 'PRESERVE_EXISTING_AGENT_CAMPAIGN'}
    if((Get-CimInstance Win32_Service -Filter "Name='KermariaVpnTunnel'").PathName -cne '"C:\Program Files\Kermaria VPN\service\Kermaria.Agent.exe" --service-tunnel'){throw 'AGENT_SERVICE_TARGET_MISMATCH'}
    if((Get-FileHash "$payload\manifest.json").Hash -cne 'MANIFEST_SHA'){throw 'AGENT_MANIFEST_MISMATCH'}
    $manifest=Get-Content "$payload\manifest.json" -Raw|ConvertFrom-Json
    foreach($file in $manifest.files){$path=[IO.Path]::GetFullPath((Join-Path $payload $file.path));if(!$path.StartsWith($payload+'\',[StringComparison]::OrdinalIgnoreCase) -or (Get-FileHash $path).Hash -ne $file.sha256){throw 'AGENT_PAYLOAD_HASH_MISMATCH'}}
    if((Get-FileHash "$service\wintun.dll").Hash -ne 'E5DA8447DC2C320EDC0FC52FA01885C103DE8C118481F683643CACC3220DAFCE'){throw 'OFFICIAL_EXISTING_WINTUN_REQUIRED'}
    $beforeProfileHash=(Get-FileHash $profile).Hash
    if($beforeProfileHash -ne (Get-FileHash "$root\profiles.before.json").Hash){throw 'PRESERVE_CONCURRENT_PROFILE_CHANGE'}
    $profiles=Get-Content $profile -Raw|ConvertFrom-Json
    $selected=@($profiles.Profiles|Where-Object {$_.Id -eq 'speed8-l3' -and $_.Organization -eq 'org-lab' -and $_.Hub -eq 'speed8-l3'})
    if($selected.Count -ne 1 -or $selected[0].ClientSha256 -ine 'F2BBBD5B73E5D6CE53411AC313B0F373FD34187BC91B0D94B19CE5F76668DCD0'){throw 'EXPECTED_LAB_DATA_PROFILE_REQUIRED'}
    if(@(Get-NetIPAddress -AddressFamily IPv4|Where-Object IPAddress -eq '10.254.88.2').Count){throw 'PRESERVE_ACTIVE_VPN_SESSION'}
    $profileAcl=Get-Acl $profile
    $selected[0].ClientSha256='9BBABA5591E91D41E1BC93DF56EE8AD69B22DCECC2724B616571A045E2B181ED'
    $selected[0].TransportRemotePort=443
    $selected[0]|Add-Member -NotePropertyName TlsEndpoints -NotePropertyValue @([pscustomobject]@{Address='198.18.10.1';Port=443}) -Force
    Copy-Item "$service\wintun.dll" "$payload\wintun.dll"
    $beforeDll=(Get-FileHash "$service\Kermaria.Agent.dll").Hash
    Stop-Service KermariaVpnTunnel;(Get-Service KermariaVpnTunnel).WaitForStatus('Stopped',[TimeSpan]::FromSeconds(20))
    Move-Item -LiteralPath $service -Destination $backup
    try{
        Move-Item -LiteralPath $payload -Destination $service
        $temporary=Join-Path (Split-Path $profile) 'profiles.certs90.tmp'
        if(Test-Path $temporary){throw 'PRESERVE_PROFILE_TEMP'}
        [IO.File]::WriteAllText($temporary,($profiles|ConvertTo-Json -Depth 12),[Text.UTF8Encoding]::new($false));Set-Acl $temporary $profileAcl
        Move-Item -LiteralPath $temporary -Destination $profile -Force
        Start-Service KermariaVpnTunnel;(Get-Service KermariaVpnTunnel).WaitForStatus('Running',[TimeSpan]::FromSeconds(20))
    }catch{
        if((Get-Service KermariaVpnTunnel).Status -ne 'Stopped'){Stop-Service KermariaVpnTunnel}
        if(Test-Path $service){Move-Item -LiteralPath $service -Destination "$root\agent-failed"}
        Move-Item -LiteralPath $backup -Destination $service
        Copy-Item "$root\profiles.before.json" $profile -Force;Set-Acl $profile $profileAcl
        Start-Service KermariaVpnTunnel
        throw 'AGENT_TLS_START_FAILED_BASELINE_RESTORED'
    }
    [pscustomobject]@{utc=[DateTimeOffset]::UtcNow.ToString('o');mode='LAB_ONLY';sourceCommit=$manifest.sourceCommit;beforeAgentDllSha256=$beforeDll;afterAgentDllSha256=(Get-FileHash "$service\Kermaria.Agent.dll").Hash;beforeProfileSha256=$beforeProfileHash;afterProfileSha256=(Get-FileHash $profile).Hash;profile=$selected[0]|Select-Object Id,ClientSha256,TransportRemotePort,TlsEndpoints,ServerName;service=Get-CimInstance Win32_Service -Filter "Name='KermariaVpnTunnel'"|Select-Object State,ProcessId;wintunUnchanged=$true;policyIssued=$false;vpnQualified=$false;dataAuthorization='BLOCKED_EXTERNAL_expired_authorization_and_expired_Rust_policy'}|ConvertTo-Json -Depth 7
}
$json=& (Join-Path $project '.codex/qualification/managed-adapters-chat-20261111/Invoke-KVP-LabGuest.ps1') -Role Client -ScriptBlock ([scriptblock]::Create($recipe.ToString().Replace('MANIFEST_SHA',$manifestSha)))
$out=Join-Path $workspace 'docs/evidence/certs90-g0-g8-20261114/migration/agent-tls-primary.json'
[IO.File]::WriteAllText($out,[string]$json+"`n",[Text.UTF8Encoding]::new($false))
Write-Output $out
