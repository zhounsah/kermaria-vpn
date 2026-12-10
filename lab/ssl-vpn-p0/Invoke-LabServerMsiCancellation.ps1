# Run from an elevated, fresh PowerShell process in the isolated guest.
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium')]
param(
    [Parameter(Mandatory)][ValidatePattern('^KVP-[A-Za-z0-9-]+$')][string]$GuestName,
    [Parameter(Mandatory)][string]$Msi,
    [Parameter(Mandatory)][ValidatePattern('^[0-9A-Fa-f]{64}$')][string]$MsiSha256,
    [Parameter(Mandatory)][guid]$BaselineProduct,
    [Parameter(Mandatory)][string]$BaselineVersion,
    [Parameter(Mandatory)][string]$Log
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$computer = Get-CimInstance Win32_ComputerSystem
$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if ($env:COMPUTERNAME -ine $GuestName -or $computer.Model -ne 'Virtual Machine' -or
    $computer.Manufacturer -ne 'Microsoft Corporation' -or $computer.PartOfDomain -or
    (Get-NetAdapter | Where-Object Status -eq 'Up') -or
    -not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Expected an elevated session on the named network-isolated Hyper-V guest.'
}
if ((Get-Process msiexec -ErrorAction SilentlyContinue) -or
    (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\InProgress')) {
    throw 'An existing Windows Installer process or transaction requires review.'
}
foreach ($key in 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer',
                 'HKCU:\SOFTWARE\Policies\Microsoft\Windows\Installer') {
    if ((Get-ItemPropertyValue -LiteralPath $key -Name DisableRollback -ErrorAction SilentlyContinue) -eq 1) {
        throw 'Rollback is disabled on this guest.'
    }
}
$Msi = (Get-Item -LiteralPath $Msi).FullName
$Log = [IO.Path]::GetFullPath($Log)
if ($Msi -notmatch '^[A-Za-z]:\\.+\.msi$' -or $Log -notmatch '^[A-Za-z]:\\.+\.log$' -or
    (Test-Path -LiteralPath $Log) -or -not (Test-Path -LiteralPath (Split-Path -Parent $Log) -PathType Container)) {
    throw 'Supply a local MSI and a fresh local log path.'
}
$pin = [IO.File]::Open($Msi, 'Open', 'Read', 'Read')
try {
    if ((Get-FileHash -InputStream $pin).Hash -ine $MsiSha256) { throw 'MSI digest mismatch.' }
    $signature = Get-AuthenticodeSignature -LiteralPath $Msi
    if ($signature.Status -ne 'Valid') { throw 'MSI Authenticode validation failed.' }
    $chain = [Security.Cryptography.X509Certificates.X509Chain]::new()
    try {
        $chain.ChainPolicy.RevocationMode = 'Online'
        $chain.ChainPolicy.RevocationFlag = 'ExcludeRoot'
        $null = $chain.ChainPolicy.ApplicationPolicy.Add([Security.Cryptography.Oid]::new('1.3.6.1.5.5.7.3.3'))
        if (-not $chain.Build($signature.SignerCertificate)) { throw 'MSI code-signing chain validation failed.' }
    } finally { $chain.Dispose() }

    $installer = New-Object -ComObject WindowsInstaller.Installer
    $db = $installer.OpenDatabase($Msi, 0)
    $view = $db.OpenView('SELECT Property, Value FROM Property')
    $properties = @{}
    try {
        $null = $view.Execute()
        while ($row = $view.Fetch()) { $properties[$row.StringData(1)] = $row.StringData(2) }
    } finally { $null = $view.Close() }
    $baseline = $BaselineProduct.ToString('B').ToUpperInvariant()
    $registry = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'
    $baselinePath = Join-Path $registry $baseline
    $targetPath = Join-Path $registry ([guid]$properties.ProductCode).ToString('B').ToUpperInvariant()
    $product = Get-ItemProperty -LiteralPath $baselinePath
    if ($properties.ProductName -cne 'Kermaria VPN Server' -or $product.DisplayName -cne 'Kermaria VPN Server' -or
        $product.DisplayVersion -cne $BaselineVersion -or
        [version]$properties.ProductVersion -le [version]$BaselineVersion -or
        (Test-Path -LiteralPath $targetPath)) { throw 'The expected baseline and newer server package are required.' }
    $management = 'KermariaVpnServerManagement'
    if ((Get-Service -Name $management).Status -ne 'Running') { throw 'The baseline management service must be active.' }
    if (-not $PSCmdlet.ShouldProcess($GuestName, 'Run the signed MSI once with controlled transaction cancellation')) { return }
    Add-Type -Path (Join-Path $PSScriptRoot 'ServerMsiCancellation.cs')
    $result = [ServerMsiCancellation]::Run($Msi, $Log)
    $versionAfter = Get-ItemPropertyValue -LiteralPath $baselinePath -Name DisplayVersion -ErrorAction SilentlyContinue
    $managementAfter = (Get-Service -Name $management -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Status)
    $restored = $versionAfter -ceq $BaselineVersion -and -not (Test-Path -LiteralPath $targetPath) -and $managementAfter -eq 'Running'
    [pscustomobject]@{
        Guest = $GuestName; MsiSha256 = $MsiSha256; Installer = $result
        BaselineVersionAfter = $versionAfter; ManagementAfter = [string]$managementAfter
        BaselineRegistrationAndServiceRestored = $restored; Log = $Log
    }
    if (-not $result.CancellationRequested -or $result.ExitCode -ne 1602 -or -not $restored) {
        throw 'Controlled cancellation or restoration is unconfirmed. Preserve the log and observe the guest before further action.'
    }
} finally {
    $pin.Dispose()
}
