$ErrorActionPreference = 'Stop'
$base = Join-Path $env:LOCALAPPDATA 'KermariaVPN\Phase10PolicySigning\p10c2-20261104-1351'
if (-not (Get-Acl -LiteralPath $base).AreAccessRulesProtected) { throw 'Run ACL not protected' }
$rows = foreach ($role in @('A','B')) {
    $passwordText = & python (Join-Path $PSScriptRoot 'Make-ClientPfx.py') $role
    if ($LASTEXITCODE -ne 0 -or $passwordText -notmatch '^[0-9a-f]{64}$') { throw "PFX generation failed for $role" }
    try {
        $secret = ConvertTo-SecureString -String $passwordText -AsPlainText -Force
        $secret | Export-Clixml -LiteralPath (Join-Path $base "client$role.pfx.pass.xml")
        $pfx = Join-Path $base "client$role.pfx"
        [pscustomobject]@{ Role=$role; File=(Split-Path $pfx -Leaf); Bytes=(Get-Item $pfx).Length; SHA256=(Get-FileHash $pfx -Algorithm SHA256).Hash; PasswordStoredWithDpapi=$true }
    } finally {
        $passwordText = $null
        $secret = $null
    }
}
$result = [pscustomobject]@{Utc=[DateTime]::UtcNow.ToString('o');Pfx=$rows}
$result | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $PSScriptRoot 'client-pfx-result.json') -Encoding utf8
$result | ConvertTo-Json -Depth 4
