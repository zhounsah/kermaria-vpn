[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('Server','Client')][string]$Role,
    [Parameter(Mandatory)][string]$EvidenceDirectory
)
$ErrorActionPreference = 'Stop'
$receipt = Get-Content -LiteralPath (Join-Path $EvidenceDirectory "vm-created-$Role.json") -Raw | ConvertFrom-Json
$baseline = Get-Content -LiteralPath (Join-Path $EvidenceDirectory "baseline-$Role.json") -Raw | ConvertFrom-Json
if ($baseline.checkpoint.vmId -ne $receipt.id -or $baseline.checkpoint.checkpoint -cne 'SSL-P0-WINDOWS-CLEAN') {
    throw 'Checkpoint du Windows propre non attesté.'
}
$package = if ($Role -eq 'Server') {
    @{file='Kermaria-VPN-Server-1.0.49-x64.msi'; version='1.0.49'; sha='3A3E0A5E476ADEF3534530C667600C92B0633334D748C30BD63714D700AF980E'}
} else {
    @{file='Kermaria-VPN-Client-1.0.14-x64.msi'; version='1.0.14'; sha='ABF6CF4124D18F82D046B1B0035E30BA4AD6FB93A84DCDFA0D210D55139CC017'}
}
$package.role = $Role
$staging = 'F:\KermariaVPN\VM\SSL-P0\Staging'
$root = 'Root-60AB363ABA5E763DE4B4FB7C5695A09C08660E5B.cer'
$calls = @{Role=$Role; EvidenceDirectory=$EvidenceDirectory}
$transfer = & (Join-Path $PSScriptRoot 'Invoke-P0Guest.ps1') @calls -HostFile @(
    (Join-Path $staging $package.file), (Join-Path $staging $root))
if (($transfer | Where-Object file -EQ $package.file).sha256 -cne $package.sha) { throw 'Copie du MSI non attestée.' }
$result = & (Join-Path $PSScriptRoot 'Invoke-P0Guest.ps1') @calls -ArgumentList $package -ScriptBlock {
    param($package)
    $ErrorActionPreference = 'Stop'
    $staging = 'C:\Kermaria-P0-Staging'
    $path = Join-Path $staging $package.file
    $hash = (Get-FileHash -LiteralPath $path).Hash
    if ($hash -cne $package.sha) { throw 'SHA-256 du MSI inattendu.' }
    if (@(Get-Service -Name 'KermariaVpn*' -ErrorAction SilentlyContinue).Count) { throw 'Installation vierge non confirmée.' }
    $rootPath = Join-Path $staging 'Root-60AB363ABA5E763DE4B4FB7C5695A09C08660E5B.cer'
    $root = [Security.Cryptography.X509Certificates.X509Certificate2]::new($rootPath)
    if ($root.HasPrivateKey -or $root.Thumbprint -cne '60AB363ABA5E763DE4B4FB7C5695A09C08660E5B') {
        throw 'Certificat public de signature inattendu.'
    }
    Import-Certificate -FilePath $rootPath -CertStoreLocation 'Cert:\LocalMachine\Root' | Out-Null
    $signature = Get-AuthenticodeSignature -LiteralPath $path
    if ($signature.Status -ne 'Valid' -or
        $signature.SignerCertificate.Thumbprint -cne '77931DA59EA5084AA8538C084B816C2CBFEEA034') {
        throw "Signature MSI refusée sur $env:COMPUTERNAME ($($signature.Status))."
    }
    $log = Join-Path $staging ('msiexec-' + $package.role + '-' + $package.version + '.log')
    if (Test-Path -LiteralPath $log) { throw 'Journal MSI déjà présent. Vérifier la dernière tentative.' }
    $arguments = @('/i', $path, '/qn', '/norestart', '/l*v', $log)
    if ($package.role -eq 'Client') { $arguments += 'KERMARIA_ENABLE_CLIENT_ACCESS=1' }
    $installer = Start-Process -FilePath "$env:SystemRoot\system32\msiexec.exe" -ArgumentList $arguments -WindowStyle Hidden -Wait -PassThru
    $registry = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue
    $installed = @($registry | Where-Object { $_.Publisher -eq 'Kermaria' -and $_.DisplayVersion -eq $package.version } |
        Select-Object DisplayName,DisplayVersion)
    [pscustomobject]@{
        utc = [DateTimeOffset]::UtcNow.ToString('o'); computer = $env:COMPUTERNAME
        role = $package.role; msiSha256 = $hash; authenticode = $signature.Status.ToString(); exitCode = $installer.ExitCode
        installed = $installed; log = $log; services = @(Get-Service 'KermariaVpn*' -ErrorAction SilentlyContinue |
            Select-Object Name,@{n='State';e={$_.Status.ToString()}})
    }
}
$result | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $EvidenceDirectory "msi-$Role.json") -Encoding utf8
$result | ConvertTo-Json -Depth 6
if ($result.exitCode -notin @(0,3010) -or @($result.installed).Count -ne 1) {
    throw "Installation MSI non confirmée. Code $($result.exitCode)."
}
