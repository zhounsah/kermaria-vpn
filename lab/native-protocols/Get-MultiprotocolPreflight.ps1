param(
    [Parameter(Mandatory)][string]$CredentialPath,
    [Parameter(Mandatory)][string]$OutputPath
)
$ErrorActionPreference = 'Stop'
$credential = Import-Clixml -LiteralPath $CredentialPath
if ($credential -isnot [pscredential]) { throw 'Identifiant DPAPI PSCredential requis.' }
$result = Invoke-Command -ComputerName 'KERMARIA-SRV-01.home.bzh' -ArgumentList $credential -ScriptBlock {
    param($cred)
    $ErrorActionPreference = 'Stop'
    if ((Get-CimInstance Win32_ComputerSystemProduct).UUID -ne '4C4C4544-004C-4E10-8053-B7C04F563333') { throw 'Hôte de laboratoire inattendu.' }
    $switch = Get-VMSwitch -Id '610823e6-33aa-49dd-9772-bb9251439b64'
    if ($switch.SwitchType -ne 'Private') { throw 'Switch non privé.' }
    $guests = foreach ($target in @(
        @{ Id='d65dce9c-1f70-4285-b57d-f2cbeb847b72'; Name='KVP-SPEED8-CLIENT-20261110' },
        @{ Id='453abdbd-cfe2-4d26-8db5-ba168b248606'; Name='KVP-NATIVE-WIN-GW-20261110' }
    )) {
        $vm = Get-VM -Id $target.Id
        if ($vm.Name -cne $target.Name) { throw 'VM inattendue.' }
        $nics = @(Get-VMNetworkAdapter -VM $vm)
        if (@($nics | Where-Object { $_.SwitchId -and $_.SwitchId -ne [guid]::Empty -and $_.SwitchId -ne $switch.Id }).Count) { throw 'VM raccordée hors switch privé.' }
        $guest = if ($vm.State -eq 'Running') {
            Invoke-Command -VMId $vm.Id -Credential $cred -ScriptBlock {
                $ErrorActionPreference = 'Stop'
                $state='C:\ProgramData\KermariaVpnL3Active'
                [ordered]@{
                    computer=$env:COMPUTERNAME
                    uuid=(Get-CimInstance Win32_ComputerSystemProduct).UUID
                    os=(Get-CimInstance Win32_OperatingSystem).Caption
                    services=@(Get-Service 'Kermaria*','RemoteAccess','RasMan' -ErrorAction SilentlyContinue | Select-Object Name,Status)
                    runningTasks=@(Get-ScheduledTask -TaskName '*KVP*' -ErrorAction SilentlyContinue | Where-Object State -eq 'Running' | Select-Object TaskName)
                    adapters=@(Get-NetAdapter -IncludeHidden | Select-Object Name,InterfaceIndex,InterfaceGuid,Status,MacAddress)
                    addresses=@(Get-NetIPAddress -AddressFamily IPv4 | Select-Object InterfaceIndex,IPAddress,PrefixLength)
                    routes=@(Get-NetRoute -AddressFamily IPv4 | Select-Object InterfaceIndex,DestinationPrefix,NextHop,RouteMetric)
                    labFiles=@(Get-ChildItem 'C:\LAB_ONLY' -File -ErrorAction SilentlyContinue | Select-Object Name,Length)
                    protectedProfileFiles=@(Get-ChildItem $state -File -ErrorAction SilentlyContinue | Select-Object Name,Length)
                    certificates=@(Get-ChildItem Cert:\LocalMachine\My | Select-Object Subject,NotBefore,NotAfter,Thumbprint,HasPrivateKey)
                }
            }
        } else { $null }
        [ordered]@{ vm=$vm.Name; id=$vm.Id; state=$vm.State.ToString(); guest=$guest }
    }
    [ordered]@{ scope='LAB_ONLY_READ_ONLY'; observedAt=[DateTimeOffset]::UtcNow; switch=$switch.Name; switchId=$switch.Id; guests=@($guests) }
}
$json = $result | ConvertTo-Json -Depth 12
[IO.File]::WriteAllText([IO.Path]::GetFullPath($OutputPath),$json,[Text.UTF8Encoding]::new($false))
Write-Output 'Prévol lecture seule conservé ; aucun service, profil ou réseau modifié.'
