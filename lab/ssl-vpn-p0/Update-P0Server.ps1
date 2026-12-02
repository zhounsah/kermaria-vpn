[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$EvidenceDirectory,
    [Parameter(Mandatory)][ValidatePattern('^[0-9A-Fa-f]{64}$')][string]$ExpectedSha256
)
$ErrorActionPreference = 'Stop'
$file = 'Kermaria-VPN-Server-1.0.50-x64.msi'
$stage = 'F:\KermariaVPN\VM\SSL-P0\Staging'
$calls = @{Role='Server'; EvidenceDirectory=$EvidenceDirectory}
$transfer = & (Join-Path $PSScriptRoot 'Invoke-P0Guest.ps1') @calls -HostFile (Join-Path $stage $file)
if ($transfer.sha256 -ine $ExpectedSha256) { throw 'MSI correctif différent du manifeste de livraison.' }
$result = & (Join-Path $PSScriptRoot 'Invoke-P0Guest.ps1') @calls -ArgumentList $ExpectedSha256 -ScriptBlock {
    param([string]$expected)
    $ErrorActionPreference = 'Stop'
    $msi = 'C:\Kermaria-P0-Staging\Kermaria-VPN-Server-1.0.50-x64.msi'
    $log = 'C:\Kermaria-P0-Staging\msiexec-Server-1.0.50-upgrade.log'
    $receipt = 'C:\ProgramData\KermariaVPN\Server\confirmed-rights-application.json'
    $scope = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
    function Get-Version {
        @(Get-ItemProperty $scope -ErrorAction SilentlyContinue |
            Where-Object { $_.Publisher -eq 'Kermaria' -and $_.DisplayName -eq 'Kermaria VPN Server' } |
            Select-Object -ExpandProperty DisplayVersion)
    }
    if ($env:COMPUTERNAME -cne 'KVP-P0-SERVER' -or
        @(Get-Version).Count -ne 1 -or (Get-Version) -ne '1.0.49' -or (Test-Path -LiteralPath $log)) {
        throw 'Cible de mise à niveau ou état MSI différent.'
    }
    $pin = (Get-FileHash -LiteralPath $msi).Hash
    $signature = Get-AuthenticodeSignature -LiteralPath $msi
    if ($pin -ine $expected -or $signature.Status -ne 'Valid' -or
        $signature.SignerCertificate.Thumbprint -cne '77931DA59EA5084AA8538C084B816C2CBFEEA034') {
        throw 'Signature ou SHA-256 du MSI correctif refusé.'
    }
    $priorHash = (Get-FileHash -LiteralPath $receipt).Hash
    $before = Get-Content -LiteralPath $receipt -Raw | ConvertFrom-Json
    if ($before.schema -cne 'kermaria-confirmed-rights-application-v1' -or $before.organizationId -cne 'ssl-p0-org' -or
        $before.before.revision -ne 1 -or $before.revision -ne 2 -or $before.custodianPin -or $before.outcome) {
        throw 'Reçu de garde locale en attente différent.'
    }
    $process = Start-Process -FilePath "$env:SystemRoot\system32\msiexec.exe" -WindowStyle Hidden `
        -ArgumentList @('/i',$msi,'/qn','/norestart','/l*v',$log) -Wait -PassThru
    $version = @(Get-Version)
    $afterHash = (Get-FileHash -LiteralPath $receipt).Hash
    $after = Get-Content -LiteralPath $receipt -Raw | ConvertFrom-Json
    $bound = $before.policySha256 -ceq $after.policySha256 -and $before.scope -ceq $after.scope -and
        $before.revision -eq $after.revision -and $before.before.publication_sha256 -ceq $after.before.publication_sha256
    [pscustomobject]@{
        computer=$env:COMPUTERNAME; msiSha256=$pin; signature=$signature.Status.ToString(); exitCode=$process.ExitCode
        installedVersion=$version; receiptRevision=$after.revision; receiptPolicySha256=$after.policySha256
        receiptBeforeSha256=$priorHash; receiptAfterSha256=$afterHash; receiptStillBound=$bound
        receiptOutcome=$after.outcome; managementService=(Get-Service KermariaVpnServerManagement).Status.ToString()
    }
}
$result | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $EvidenceDirectory 'upgrade-Server-1.0.50.json') -Encoding utf8
$result | ConvertTo-Json -Depth 6
if ($result.exitCode -notin @(0,3010) -or $result.installedVersion -ne '1.0.50' -or -not $result.receiptStillBound) {
    throw 'Mise à niveau du serveur ou conservation du reçu non confirmée.'
}
