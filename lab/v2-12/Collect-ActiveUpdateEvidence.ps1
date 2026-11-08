param(
    [Parameter(Mandatory)][string]$CredentialFile,
    [Parameter(Mandatory)][string]$OutputFile
)
$ErrorActionPreference = 'Stop'
$credential = Import-Clixml -LiteralPath $CredentialFile
$record = Invoke-Command -ComputerName KERMARIA-SRV-01.home.bzh -ArgumentList $credential -ScriptBlock {
    param($guestCredential)
    Invoke-Command -VMId '69cc8775-23ae-4651-90e7-1804cf8ad68b' -Credential $guestCredential -ScriptBlock {
        $ErrorActionPreference = 'Stop'
        if ($env:COMPUTERNAME -ne 'KVP-P10D-C2') { throw 'Cible de laboratoire différente.' }
        $root = 'C:\ProgramData\KermariaVPN\ActiveUpdate'
        $staging = Join-Path $root 'ApplyLab'
        $events = @(Get-WinEvent -FilterHashtable @{LogName='Application';ProviderName='Application';StartTime=(Get-Date).AddMinutes(-30)} -MaxEvents 10000 -ErrorAction SilentlyContinue |
            Where-Object { ($_.Properties.Value -join '') -match 'update_state|"event_name":"l3_control"' } |
            Select-Object -First 60 @{n='utc';e={$_.TimeCreated.ToUniversalTime().ToString('o')}}, @{n='data';e={@($_.Properties.Value)}})
        $records = @{}
        foreach ($name in @('handoff.v1.json','handoff-binding.v1.json','helper-last-failure.v1.json','update-apply.v1.json','result.v1.json','result-acked.v1')) {
            $path = Join-Path $staging $name
            if (Test-Path -LiteralPath $path) { $records[$name] = [IO.File]::ReadAllText($path) }
        }
        $package = Join-Path $staging 'package.msi'
        $packageEvidence = $null
        if (Test-Path -LiteralPath $package) {
            $signature = Get-AuthenticodeSignature -LiteralPath $package
            $packageEvidence = [ordered]@{size=(Get-Item -LiteralPath $package).Length;sha256=(Get-FileHash -LiteralPath $package).Hash;authenticode=$signature.Status.ToString()}
        }
        [pscustomobject]@{
            schema = 'kermaria-v212-native-observation-v1'
            utc = [DateTimeOffset]::UtcNow.ToString('o')
            computer = $env:COMPUTERNAME
            boot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().ToString('o')
            services = @(Get-CimInstance Win32_Service | Where-Object Name -in @('KermariaVpnL3ActiveClient','KermariaVpnL3ActiveUpdate','msiserver') | Select-Object Name,State,StartMode,StartName,ProcessId)
            products = @(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*' | Where-Object DisplayName -like '*Kermaria*' | Select-Object PSChildName,DisplayName,DisplayVersion)
            adapters = @(Get-NetAdapter | Select-Object Name,InterfaceDescription,Status)
            maintenance = Test-Path -LiteralPath 'C:\ProgramData\KermariaVpnL3Active\update-maintenance.v1'
            profileSha256 = (Get-FileHash -LiteralPath 'C:\ProgramData\KermariaVpnL3Active\profiles.json').Hash
            installedFiles = @('Kermaria.L3Active.Client.exe','service\Kermaria.Agent.exe','updater\Kermaria.Update.Service.exe','updater\Kermaria.Update.dll' | ForEach-Object {
                $file = Join-Path 'C:\Program Files\Kermaria VPN Client L3 actif' $_
                if (Test-Path -LiteralPath $file) { Get-FileHash -LiteralPath $file | Select-Object Path,Hash }
            })
            records = $records
            package = $packageEvidence
            logs = @(Get-ChildItem -LiteralPath $staging -File -Filter '*.log' | Select-Object Name,Length,LastWriteTimeUtc)
            quarantine = @(Get-ChildItem -LiteralPath (Join-Path $staging 'Quarantine') -ErrorAction SilentlyContinue | Select-Object Name)
            processes = @(Get-Process -Name msiexec,Kermaria.Update.ApplyLab -ErrorAction SilentlyContinue | Select-Object ProcessName,Id,StartTime)
            events = $events
            installerEvents = @(Get-WinEvent -FilterHashtable @{LogName='Application';ProviderName='MsiInstaller';StartTime=(Get-Date).AddMinutes(-30)} -MaxEvents 30 -ErrorAction SilentlyContinue | Select-Object Id,@{n='utc';e={$_.TimeCreated.ToUniversalTime().ToString('o')}},Message)
        }
    }
}
$record | ConvertTo-Json -Depth 9 | Set-Content -LiteralPath $OutputFile -Encoding utf8
$record | Select-Object utc,computer,services,products,maintenance,records,package,logs,processes | ConvertTo-Json -Depth 7
