param()
$ErrorActionPreference = 'Stop'
$base = Join-Path $env:LOCALAPPDATA 'KermariaVPN\Phase10PolicySigning\REPRISE_20261104_0640'
if (-not (Get-Acl -LiteralPath $base).AreAccessRulesProtected) { throw 'DACL de campagne non protégée' }
$script = Join-Path $PSScriptRoot 'make-client-pfx.py'
$passwordText = & python $script REPRISE_20261104_0640
if ($LASTEXITCODE -ne 0 -or $passwordText -notmatch '^[0-9a-f]{64}$') { throw 'Génération PFX invalide' }
try {
    $secret = ConvertTo-SecureString -String $passwordText -AsPlainText -Force
    $secret | Export-Clixml -LiteralPath (Join-Path $base 'clientA.pfx.pass.xml')
    $pfx = Join-Path $base 'clientA.pfx'
    [pscustomobject]@{
        Utc = (Get-Date).ToUniversalTime().ToString('o')
        Name = 'clientA.pfx'
        Bytes = (Get-Item -LiteralPath $pfx).Length
        Sha256 = (Get-FileHash -LiteralPath $pfx -Algorithm SHA256).Hash
        PasswordStoredWithDpapi = $true
    } | ConvertTo-Json -Compress
} finally {
    $passwordText = $null
    $secret = $null
}
