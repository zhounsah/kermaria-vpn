# LAB_ONLY — collecte locale en lecture seule ; aucune création, modification ou connexion distante.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$principal = [Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()
$os = Get-CimInstance Win32_OperatingSystem
$computer = Get-CimInstance Win32_ComputerSystem
[pscustomobject]@{ Computer = $env:COMPUTERNAME; CollectedUtc = [DateTime]::UtcNow.ToString('o'); IsAdministrator = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator); OS = $os.Caption; FreeMemoryMB = [math]::Round($os.FreePhysicalMemory / 1024); HypervisorPresent = $computer.HypervisorPresent }
Get-PSDrive -PSProvider FileSystem | Select-Object Name, Free, Used
foreach ($command in @('Get-VM', 'Get-VMSwitch')) {
    try {
        if (-not (Get-Command $command -ErrorAction SilentlyContinue)) { throw 'Module Hyper-V ou commande indisponible.' }
        if ($command -eq 'Get-VM') { Get-VM -ErrorAction Stop | Select-Object Name, Id, State, MemoryStartup, Generation }
        else { Get-VMSwitch -ErrorAction Stop | Select-Object Name, Id, SwitchType }
    } catch { Write-Warning "$command : collecte impossible : $($_.Exception.Message)" }
}
