# Lecture seule du prévol Windows Core V0.1. Aucun secret ni contenu de profil n'est exporté.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidatePattern('^KVP-[A-Za-z0-9-]+$')][string]$VMName,
    [Parameter(Mandatory)][string]$HyperVHost,
    [Parameter(Mandatory)][pscredential]$GuestCredential
)
$ErrorActionPreference = 'Stop'
$vm = Get-VM -ComputerName $HyperVHost -Name $VMName -ErrorAction Stop
if (@($vm).Count -ne 1 -or $vm.State -ne 'Running') { throw 'VM LAB absente, ambiguë ou arrêtée' }
$adapters = @(Get-VMNetworkAdapter -VM $vm -ErrorAction Stop)
if ($adapters.Count -eq 0 -or $adapters.Where({ [string]::IsNullOrWhiteSpace($_.SwitchName) }).Count) {
    throw 'Interface de contrôle LAB absente ou détachée'
}
$switches = @(Get-VMSwitch -ComputerName $HyperVHost -ErrorAction Stop)
foreach ($adapter in $adapters) {
    $matches = @($switches.Where({ $_.Name -eq $adapter.SwitchName }))
    if ($matches.Count -ne 1 -or $matches[0].SwitchType -ne 'Private') {
        throw 'VM hors commutateurs privés LAB_ONLY'
    }
}
$firmware = Get-VMFirmware -VM $vm -ErrorAction Stop
$snapshots = @(Get-VMSnapshot -VM $vm -ErrorAction SilentlyContinue | Select-Object Name,Id,CreationTime)
$hostSession = New-PSSession -ComputerName $HyperVHost -ErrorAction Stop
try {
    $guest = Invoke-Command -Session $hostSession -ArgumentList $GuestCredential,$vm.Id -ScriptBlock {
        param([pscredential]$credential, [guid]$vmId)
        Invoke-Command -VMId $vmId -Credential $credential -ScriptBlock {
            $pnp = @(Get-PnpDevice -Class Net -ErrorAction Stop | Where-Object FriendlyName -like 'Kermaria VPN*')
            $pnpState = foreach ($device in $pnp) {
                $properties = @(Get-PnpDeviceProperty -InstanceId $device.InstanceId -KeyName 'DEVPKEY_Device_DriverInfPath','DEVPKEY_Device_Service' -ErrorAction SilentlyContinue)
                [pscustomobject]@{
                    Name = $device.FriendlyName
                    InstanceId = $device.InstanceId
                    Status = [string]$device.Status
                    Inf = ($properties | Where-Object KeyName -eq 'DEVPKEY_Device_DriverInfPath' | Select-Object -First 1 -ExpandProperty Data)
                    DriverService = ($properties | Where-Object KeyName -eq 'DEVPKEY_Device_Service' | Select-Object -First 1 -ExpandProperty Data)
                }
            }
            $driverPath = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\KermariaVpnLab' -ErrorAction SilentlyContinue).ImagePath
            $resolvedDriverPath = if ($driverPath -match '^\\SystemRoot\\') { $driverPath -replace '^\\SystemRoot', $env:windir } else { $driverPath }
            $agentPath = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\KermariaVpnLabAgent' -ErrorAction SilentlyContinue).ImagePath
            $manifestPath = Join-Path $env:ProgramData 'KermariaVpnLab\profiles.json'
            $deviceGuard = Get-CimInstance Win32_DeviceGuard -Namespace root\Microsoft\Windows\DeviceGuard -ErrorAction SilentlyContinue
            $verifierLines = @(verifier.exe /querysettings 2>&1 | Select-Object -First 24 | ForEach-Object { [string]$_ })
            $verifierCode = $LASTEXITCODE
            [pscustomobject]@{
                Computer = $env:COMPUTERNAME
                Os = (Get-CimInstance Win32_OperatingSystem -ErrorAction Stop).Caption
                Pnp = @($pnpState)
                Miniports = @(Get-NetAdapter -ErrorAction Stop | Where-Object InterfaceDescription -like 'Kermaria VPN*' |
                    Select-Object Name,Status,MacAddress,InterfaceGuid,ifIndex,LinkSpeed)
                DriverSha256 = if ($resolvedDriverPath -and (Test-Path -LiteralPath $resolvedDriverPath)) {
                    (Get-FileHash -LiteralPath $resolvedDriverPath -Algorithm SHA256).Hash
                } else { $null }
                AgentService = @(Get-Service -Name KermariaVpnLabAgent -ErrorAction SilentlyContinue |
                    ForEach-Object { [pscustomobject]@{ Name = $_.Name; Status = [string]$_.Status } })
                AgentImagePath = $agentPath
                MachineManifestPresent = Test-Path -LiteralPath $manifestPath
                MachineManifestSha256 = if (Test-Path -LiteralPath $manifestPath) {
                    (Get-FileHash -LiteralPath $manifestPath -Algorithm SHA256).Hash
                } else { $null }
                VbsStatus = $deviceGuard.VirtualizationBasedSecurityStatus
                SecurityServicesRunning = @($deviceGuard.SecurityServicesRunning)
                VerifierExitCode = $verifierCode
                VerifierSummary = @($verifierLines)
                TestSigning = @(bcdedit /enum | Select-String 'testsigning' | ForEach-Object Line)
            }
        }
    }
} finally { Remove-PSSession $hostSession }
[pscustomobject]@{
    Mode = 'LAB_ONLY_READ_ONLY'
    ObservedAtUtc = [DateTimeOffset]::UtcNow.ToString('o')
    HyperVHost = $HyperVHost
    VMName = $vm.Name
    VMId = [string]$vm.Id
    State = [string]$vm.State
    SecureBoot = [string]$firmware.SecureBoot
    Switches = @($adapters | Select-Object Name,SwitchName)
    Checkpoints = $snapshots
    Guest = $guest | Select-Object Computer,Os,Pnp,Miniports,DriverSha256,AgentService,AgentImagePath,MachineManifestPresent,MachineManifestSha256,VbsStatus,SecurityServicesRunning,VerifierExitCode,VerifierSummary,TestSigning
} | ConvertTo-Json -Depth 8
