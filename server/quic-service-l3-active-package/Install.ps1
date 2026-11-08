[CmdletBinding()]
param([Parameter(Mandatory)][string]$ProvisioningDirectory,
      [Parameter(Mandatory)][ValidatePattern("^[0-9A-Fa-f]{64}$")][string]$TrustedPolicyKeySha256,
      [Parameter(Mandatory)][ValidatePattern("^[0-9A-Fa-f]{40}$")][string]$TrustedCodeSignerThumbprint)
$ErrorActionPreference = 'Stop'
$name = 'KermariaVpnQuicL3Active'
if (Get-Service -Name $name -ErrorAction SilentlyContinue) { throw 'Le service existe déjà.' }
$manifest = ConvertFrom-Json -InputObject (Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot 'manifest.json'))
if ($manifest.Count -lt 3) { throw 'Manifeste incomplet.' }
foreach ($entry in $manifest) {
    if ([IO.Path]::IsPathRooted($entry.Path) -or $entry.Path -match '(^|[\\/])\.\.([\\/]|$)') { throw 'Chemin de manifeste invalide.' }
    $file = Join-Path $PSScriptRoot $entry.Path
    if ((Get-FileHash -Algorithm SHA256 -LiteralPath $file).Hash -ne $entry.SHA256) { throw "Empreinte incorrecte : $($entry.Path)" }
}
foreach ($nameFile in @('Install.ps1','Uninstall.ps1','Admin.ps1',
        'Kermaria.QuicServiceL3Active.exe','Kermaria.QuicServiceL3Active.dll','kvp-server-active.exe')) {
    $signature = Get-AuthenticodeSignature -LiteralPath (Join-Path $PSScriptRoot $nameFile)
    if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Thumbprint -ne $TrustedCodeSignerThumbprint) {
        throw "Signature ou signataire invalide : $nameFile"
    }
}
# Vérification en lecture seule avant toute création de dossier ou de service.
$provision = Get-Item -LiteralPath $ProvisioningDirectory -Force
if (-not $provision.PSIsContainer -or $provision.FullName -notmatch '^[A-Za-z]:\\' -or
    $provision.FullName.StartsWith('\\') -or
    [IO.DriveInfo]::new([IO.Path]::GetPathRoot($provision.FullName)).DriveType -ne 'Fixed') {
    throw 'Répertoire de provisionnement local fixe requis.'
}
$allowed = @('S-1-5-18','S-1-5-32-544')
for ($d=$provision; $null -ne $d; $d=$d.Parent) {
    if (($d.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'Chemin de provisionnement redirigé.' }
    $acl = Get-Acl -LiteralPath $d.FullName
    if ($d.FullName -eq $provision.FullName) {
        if (-not $acl.AreAccessRulesProtected) { throw 'DACL du provisionnement non protégée.' }
        $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
        if ($owner -notin $allowed) { throw 'Propriétaire du provisionnement non fiable.' }
        foreach ($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
            if ($rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference.Value -notin $allowed) { throw 'ACL de provisionnement non fiable.' }
        }
    }
}
$required = @('service.json','server.der','server-key.der','client-ca.der','client.crl','policy.json','policy.sig','policy-public.bin','journal-key.bin','policy-state')
foreach ($file in $required) {
    $item = Get-Item -LiteralPath (Join-Path $provision.FullName $file) -Force
    if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw "Fichier de provisionnement invalide : $file" }
    $acl = Get-Acl -LiteralPath $item.FullName
    if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $allowed) { throw "Propriétaire non fiable : $file" }
    foreach ($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) { if ($rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference.Value -notin $allowed) { throw "ACL non fiable : $file" } }
}
$keyPath = Join-Path $provision.FullName 'policy-public.bin'
if ((Get-FileHash -LiteralPath $keyPath -Algorithm SHA256).Hash -ne $TrustedPolicyKeySha256) { throw 'Clé de politique non reconnue.' }
$config = Get-Content -Raw -Encoding UTF8 -LiteralPath (Join-Path $provision.FullName 'service.json') | ConvertFrom-Json
if ([string]::IsNullOrWhiteSpace($config.organization) -or $config.mode -cne 'ACTIVE_CANDIDATE') { throw 'Configuration active invalide.' }
$verifyArgs = @('--verify-provision') + @('server.der','server-key.der','client-ca.der','client.crl','policy.json','policy.sig','policy-public.bin' | ForEach-Object { Join-Path $provision.FullName $_ }) + @([string]$config.organization)
$verifyOutput = & (Join-Path $PSScriptRoot 'kvp-server-active.exe') @verifyArgs
if ($LASTEXITCODE -ne 0) { throw 'Validation cryptographique du provisionnement échouée.' }
try { $verify = $verifyOutput | ConvertFrom-Json } catch { throw 'Réponse de validation invalide.' }
if ($verify.mode -cne 'verify-provision' -or $verify.valid -cne $true) { throw 'Validation cryptographique du provisionnement refusée.' }
$dest = Join-Path $env:ProgramFiles 'KermariaVPN\L3RelayActive'
if (Test-Path -LiteralPath $dest) { throw 'Dossier produit déjà présent.' }
New-Item -ItemType Directory -Path $dest | Out-Null
& icacls.exe $dest /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'ACL produit non appliquée.' }
Get-ChildItem -LiteralPath $PSScriptRoot -Force | Copy-Item -Destination $dest -Recurse
$root = Join-Path $env:ProgramData 'KermariaVPN\L3RelayActive'
if (Test-Path -LiteralPath $root) { throw 'Dossier de données déjà présent.' }
New-Item -ItemType Directory -Path $root | Out-Null
& icacls.exe $root /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'ACL données non appliquée.' }
$required = @('service.json','server.der','server-key.der','client-ca.der','client.crl','policy.json','policy.sig','policy-public.bin','journal-key.bin','policy-state')
foreach ($file in $required) { $source = Join-Path $ProvisioningDirectory $file; if (-not (Test-Path -LiteralPath $source -PathType Leaf)) { throw "Fichier de provisionnement absent : $file" }; Copy-Item -LiteralPath $source -Destination (Join-Path $root $file) }
Copy-Item -LiteralPath (Join-Path $dest 'kvp-server-active.exe') -Destination (Join-Path $root 'kvp-server-active.exe')
foreach ($log in @('stdout.log','stderr.log','admin-audit.jsonl')) { New-Item -ItemType File -Path (Join-Path $root $log) | Out-Null }
# Copied files can carry source ACLs; force inheritance from the protected root.
& icacls.exe (Join-Path $root '*') /reset /T /C | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'ACL des fichiers de données non appliquée.' }

$exe = Join-Path $dest 'Kermaria.QuicServiceL3Active.exe'
New-Service -Name $name -BinaryPathName ('"' + $exe + '"') -DisplayName 'Kermaria VPN QUIC L3 actif candidat' -StartupType Manual -ErrorAction Stop | Out-Null
$created = Get-CimInstance Win32_Service -Filter "Name='$name'" -ErrorAction Stop
if ($created.StartName -ne 'LocalSystem' -or $created.StartMode -ne 'Manual') { throw 'Identité ou démarrage SCM incorrect.' }
Write-Output 'Service installé en démarrage manuel avec données provisionnées.'
