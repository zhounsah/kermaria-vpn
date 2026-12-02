[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
if($env:COMPUTERNAME -cne 'KERMARIA-SRV-01'){throw 'WRONG_HYPERV_HOST'}
$root='F:\KermariaVPN\VM\IPSEC-S2S-20261202'
$vm=Get-VM -Id '85e509cf-fc64-42de-92bd-f7aa3da20516'
if($vm.Name -cne 'KVP-IPSEC-S2S-WINDOWS' -or $vm.State -ne 'Running'){throw 'VM_SCOPE_MISMATCH'}
$adapters=@(Get-VMNetworkAdapter -VM $vm)
if($adapters.Count -ne 2 -or @($adapters|Where-Object {$_.SwitchName -notin @('KVP-IPSEC-S2S-WAN','KVP-IPSEC-S2S-LAN-A') -or (Get-VMSwitch -Id $_.SwitchId).SwitchType -ne 'Private'}).Count){throw 'NETWORK_SCOPE_MISMATCH'}
$vault=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'KermariaQualification-IPsec-S2S'
$guest=Import-Clixml -LiteralPath (Join-Path $vault 'Server.cred.xml')
$result=Invoke-Command -VMId $vm.Id -Credential $guest -ScriptBlock {
    $ErrorActionPreference='Stop'
    if($env:COMPUTERNAME -cne 'KVP-S2S-WIN' -or (Get-CimInstance Win32_ComputerSystem).PartOfDomain -or @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue).Count){throw 'GUEST_SCOPE_MISMATCH'}
    Add-Type -AssemblyName System.Net.Http
    $client=[Net.Http.HttpClient]::new()
    try {
        $client.Timeout=[TimeSpan]::FromSeconds(10)
        $paths=@('/api/v1/site-to-site?organizationId=ipsec-lab','/api/v1/site-to-site/runtime?organizationId=ipsec-lab')
        $observations=@(foreach($path in $paths){
            $response=$client.GetAsync('http://127.0.0.1:19149'+$path).GetAwaiter().GetResult()
            try {[pscustomobject]@{path=$path;status=[int]$response.StatusCode}} finally {$response.Dispose()}
        })
        $version=@(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue|Where-Object {$_.Publisher -eq 'Kermaria' -and $_.DisplayName -eq 'Kermaria VPN Server'}|Select-Object -ExpandProperty DisplayVersion)
        [pscustomobject]@{computer=$env:COMPUTERNAME;version=$version;unauthenticated=$observations;utc=[datetime]::UtcNow.ToString('o')}
    } finally {$client.Dispose()}
}
$path=Join-Path $root 'windows-unauthenticated-read-1.0.57.json'
if(Test-Path -LiteralPath $path){throw 'RECEIPT_EXISTS'}
$result|ConvertTo-Json -Depth 5|Set-Content -LiteralPath $path -Encoding UTF8
if(@($result.version).Count -ne 1 -or $result.version[0] -cne '1.0.57' -or @($result.unauthenticated).Count -ne 2 -or @($result.unauthenticated|Where-Object status -notin @(401,403)).Count){throw 'UNAUTHENTICATED_REFUSAL_UNCONFIRMED'}
