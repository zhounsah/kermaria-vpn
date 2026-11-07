<# Recette destructive limitée à l'essai MSI négatif, uniquement dans la VM MSI désignée.
   Le checkpoint, le réseau privé et la correspondance UUID Hyper-V/SMBIOS sont
   vérifiés par l'opérateur AVANT l'exécution dans l'invité. #>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ExpectedGuestName,
    [Parameter(Mandatory)][guid]$ExpectedGuestSmbiosUuid,
    [Parameter(Mandatory)][string]$MsiPath,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-fA-F]{64}$')][string]$ExpectedMsiSha256,
    [Parameter(Mandatory)][string]$EvidenceDirectory
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Administrateur élevé requis.' }
if ($ExpectedGuestName -notmatch '^KVP-[A-Za-z0-9-]+$' -or $env:COMPUTERNAME -ine $ExpectedGuestName) { throw 'Nom invité KVP attendu non vérifié.' }
if ($ExpectedGuestSmbiosUuid -eq [guid]::Empty) { throw 'UUID SMBIOS nul interdit.' }
$computer = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
$uuid = [guid](Get-CimInstance Win32_ComputerSystemProduct -ErrorAction Stop).UUID
if (-not $computer.HypervisorPresent -or $uuid -ne $ExpectedGuestSmbiosUuid) { throw 'Hyperviseur ou UUID SMBIOS non vérifié.' }

$msi = (Get-Item -LiteralPath $MsiPath -ErrorAction Stop).FullName
if (-not [IO.Path]::IsPathRooted($msi) -or $msi.StartsWith('\\') -or [IO.Path]::GetExtension($msi) -ine '.msi') { throw 'MSI local requis.' }
$msiHash = (Get-FileHash -LiteralPath $msi -Algorithm SHA256).Hash
if ($msiHash -ine $ExpectedMsiSha256) { throw 'Empreinte MSI incorrecte.' }
$out = [IO.Path]::GetFullPath($EvidenceDirectory)
if (-not [IO.Path]::IsPathRooted($out) -or $out.StartsWith('\\') -or (Test-Path -LiteralPath $out)) { throw 'Répertoire de preuve local neuf requis.' }

$installer = New-Object -ComObject WindowsInstaller.Installer
$db = $installer.OpenDatabase($msi, 0)
$view = $db.OpenView("SELECT ``Value`` FROM ``Property`` WHERE ``Property`` = 'ProductCode'")
$view.Execute()
$record = $view.Fetch()
if ($null -eq $record) { throw 'ProductCode MSI absent.' }
$productCode = $record.StringData(1)
if ($productCode -notmatch '^\{[0-9A-Fa-f-]{36}\}$') { throw 'ProductCode MSI invalide.' }
$view.Close()

function Get-State {
    $drivers = @(Get-CimInstance Win32_PnPSignedDriver -ErrorAction Stop | Where-Object { $_.DeviceClass -ieq 'NET' -and $_.DeviceName -like 'Kermaria VPN*' } | Select-Object DeviceID,DeviceName,DriverVersion)
    $service = @(Get-CimInstance Win32_Service -Filter "Name='KermariaVpnLabAgent'" -ErrorAction Stop | Select-Object Name,State,PathName)
    [ordered]@{
        drivers = $drivers
        service = $service
        installDirectoryPresent = (Test-Path -LiteralPath (Join-Path $env:ProgramFiles 'Kermaria VPN LAB_ONLY'))
        markerPresent = (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Kermaria\VpnLabMsi')
        productPresent = (Test-Path -LiteralPath ("HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\" + $productCode))
    }
}
$before = Get-State
if ($before.drivers.Count -ne 0 -or $before.service.Count -ne 0 -or $before.installDirectoryPresent -or $before.markerPresent -or $before.productPresent) { throw 'Baseline non vierge ou miniport présent : essai refusé.' }

New-Item -ItemType Directory -Path $out -ErrorAction Stop | Out-Null
$log = Join-Path $out 'msiexec.log'
$resultPath = Join-Path $out 'result.json'
$result = [ordered]@{ schema = 1; outcome = 'INCONCLUSIVE'; scope = 'LAB_ONLY'; guest = $env:COMPUTERNAME; smbios_uuid = $uuid.ToString(); product_code = $productCode; msi_sha256 = $msiHash.ToLowerInvariant(); before = $before; exit_code = $null; action_code_12 = $false; after = $null; error = $null }
try {
    $arguments = @('/i', ('"' + $msi + '"'), '/qn', '/norestart', '/l*v', ('"' + $log + '"'))
    $process = Start-Process -FilePath (Join-Path $env:SystemRoot 'System32\msiexec.exe') -ArgumentList $arguments -PassThru -Wait
    $result.exit_code = $process.ExitCode
    $result.after = Get-State
    $content = Get-Content -LiteralPath $log -Raw -ErrorAction Stop
    $result.action_code_12 = $content -match '(?i)CustomAction\s+CheckPrerequisites\s+returned actual error code\s+12\b'
    $after = $result.after
    if ($process.ExitCode -eq 1603 -and $result.action_code_12 -and $after.drivers.Count -eq 0 -and $after.service.Count -eq 0 -and -not $after.installDirectoryPresent -and -not $after.markerPresent -and -not $after.productPresent) { $result.outcome = 'PASS_ABSENT_MINIPORT' }
} catch { $result.error = $_.Exception.Message }
finally { $result | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $resultPath -Encoding UTF8 }
if ($result.outcome -ne 'PASS_ABSENT_MINIPORT') { throw 'Recette non concluante : consulter result.json et msiexec.log.' }
Write-Output 'PASS_ABSENT_MINIPORT'
