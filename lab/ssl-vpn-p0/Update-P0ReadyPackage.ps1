[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$EvidenceDirectory,
    [Parameter(Mandatory)][ValidateSet('Server','Client')][string]$Role,
    [Parameter(Mandatory)][ValidatePattern('^[a-fA-F0-9]{64}$')][string]$ExpectedSha256,
    [ValidateSet('1.0.15','1.0.16','1.0.54')][string]$Version
)
$ErrorActionPreference = 'Stop'
$guest = Join-Path $PSScriptRoot 'Invoke-P0Guest.ps1'
if (-not $Version) { $Version = if ($Role -eq 'Server') {'1.0.54'} else {'1.0.15'} }
if (($Role -eq 'Server') -ne ($Version -eq '1.0.54')) { throw 'Version hors du rôle de recette.' }
$prior = @{ '1.0.54'='1.0.53'; '1.0.15'='1.0.14'; '1.0.16'='1.0.15' }[$Version]
$file = "Kermaria-VPN-$Role-$version-x64.msi"
$transfer = & $guest -EvidenceDirectory $EvidenceDirectory -Role $Role -HostFile (Join-Path 'F:\KermariaVPN\VM\SSL-P0\Staging' $file)
if ($transfer.sha256 -ine $ExpectedSha256) { throw 'Transfert du MSI différent.' }
$upgradeRequest = @{role=$Role; version=$version; prior=$prior; pin=$ExpectedSha256; file=$file}
$result = & $guest -EvidenceDirectory $EvidenceDirectory -Role $Role -ArgumentList $upgradeRequest -ScriptBlock {
    param($request)
    $ErrorActionPreference = 'Stop'
    if ($env:COMPUTERNAME -cne ('KVP-P0-' + $request.role.ToUpperInvariant())) { throw 'Invité différent.' }
    $server = $request.role -eq 'Server'
    $stage = 'C:\Kermaria-P0-Staging'
    $msi = Join-Path $stage $request.file
    $log = Join-Path $stage "msiexec-$($request.role)-$($request.version)-upgrade.log"
    $base = 'C:\ProgramData\KermariaVPN\Server'
    $rights = Join-Path $base 'confirmed-rights-application.json'
    $original = Join-Path $base 'engine-provision\transition-edbab9bb63724183b5b75e7c9c754c94\rights-original.json'
    $displayName = if ($server) {'Kermaria VPN Server'} else {'Kermaria VPN'}
    function Get-MsiVersion {
        @(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue |
            Where-Object { $_.Publisher -eq 'Kermaria' -and $_.DisplayName -ceq $displayName } |
            Select-Object -ExpandProperty DisplayVersion)
    }
    $installed = @(Get-MsiVersion)
    if ($installed.Count -ne 1 -or $installed[0] -ne $request.prior -or (Test-Path -LiteralPath $log)) {
        throw 'Version antérieure ou état du journal MSI inattendu.'
    }
    $before = $null
    if ($server) {
        $receipt = Get-Content -LiteralPath $rights -Raw | ConvertFrom-Json
        if ($receipt.revision -ne 3 -or $receipt.outcome -cne 'applied' -or
            (Get-FileHash -LiteralPath $original).Hash -cne 'F5148B3A423AE331169BA473A21B985AB357A841463DDD0F26D1C2761BAF059A') {
            throw 'Révision 3 clôturée ou archive originale absente.'
        }
        $before = (Get-FileHash -LiteralPath $rights).Hash
    }
    $sig = Get-AuthenticodeSignature -LiteralPath $msi
    if ((Get-FileHash -LiteralPath $msi).Hash -ine $request.pin -or $sig.Status -ne 'Valid' -or
        $sig.SignerCertificate.Thumbprint -cne '77931DA59EA5084AA8538C084B816C2CBFEEA034') { throw 'Authenticode ou SHA-256 différent.' }
    $started = [DateTime]::UtcNow
    $arguments = @('/i',$msi,'/qn','/norestart','/l*v',$log)
    if (-not $server) { $arguments += @('KERMARIA_CLIENT_CONFIG=KEEP','KERMARIA_ENABLE_CLIENT_ACCESS=1') }
    $params = @{ FilePath="$env:SystemRoot\system32\msiexec.exe"; WindowStyle='Hidden'; Wait=$true; PassThru=$true
        ArgumentList=$arguments }
    $installer = Start-Process @params
    $services = @(Get-Service -Name "KermariaVpn$($request.role)*" -ErrorAction SilentlyContinue |
        Select-Object Name,@{n='State';e={$_.Status.ToString()}})
    $after = $null
    $archive = $null
    if ($server) {
        $after = (Get-FileHash -LiteralPath $rights).Hash
        $archive = (Get-FileHash -LiteralPath $original).Hash
    }
    $diagnostics = @(Get-ChildItem 'C:\ProgramData\Kermaria VPN Installer' -File -Filter '*.diagnostic.json' -ErrorAction SilentlyContinue |
        Where-Object LastWriteTimeUtc -GE $started | ForEach-Object {
            Get-Content -LiteralPath $_.FullName -Raw | ConvertFrom-Json | Select-Object operation,action,code
        })
    [pscustomobject]@{
        computer=$env:COMPUTERNAME; utc=[DateTimeOffset]::UtcNow.ToString('o')
        previous=$installed[0]; installed=@(Get-MsiVersion); exitCode=$installer.ExitCode; package=$request.pin
        signature=$sig.Status.ToString(); services=$services; receiptBefore=$before; receiptAfter=$after; archivedOriginal=$archive
        diagnostics=$diagnostics; logHash=(Get-FileHash -LiteralPath $log).Hash
    }
}
$result | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath (Join-Path $EvidenceDirectory "upgrade-$Role-$version.json") -Encoding utf8
$result | ConvertTo-Json -Depth 10
if ($result.exitCode -ne 0 -or @($result.installed).Count -ne 1 -or $result.installed[0] -ne $version -or
    ($Role -eq 'Server' -and $result.receiptBefore -cne $result.receiptAfter)) { throw 'Mise à niveau du banc non confirmée.' }
