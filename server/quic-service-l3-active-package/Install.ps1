[CmdletBinding(DefaultParameterSetName='Provision')]
param([Parameter(Mandatory,ParameterSetName='Provision')][string]$ProvisioningDirectory,
      [Parameter(Mandatory,ParameterSetName='Reuse')][switch]$ReuseExistingData,
      [Parameter(Mandatory)][ValidatePattern("^[0-9A-Fa-f]{64}$")][string]$TrustedPolicyKeySha256,
      [Parameter(Mandatory)][ValidatePattern("^[0-9A-Fa-f]{40}$")][string]$TrustedCodeSignerThumbprint,
      [string]$LogPath)
$ErrorActionPreference = 'Stop'

# Journal à vocabulaire fermé : jamais de transcript, d'arguments, de sortie native
# ou de texte d'exception. Le fichier optionnel doit être nouveau, hors du produit.
function Assert-LocalTree([string]$Path) {
    $full = [IO.Path]::GetFullPath($Path)
    if ($Path -cne $full -or $full -notmatch '^[A-Za-z]:\\' -or $full.Substring(3).Contains(':') -or
        [IO.DriveInfo]::new([IO.Path]::GetPathRoot($full)).DriveType -ne 'Fixed') { throw 'Chemin local fixe requis.' }
    for ($current = $full; $current; $current = [IO.Path]::GetDirectoryName($current)) {
        if (Test-Path -LiteralPath $current) {
            if ((Get-Item -LiteralPath $current -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Chemin redirigé.' }
        }
    }
    # Parcours explicite : ne jamais descendre dans une jonction avant de la refuser.
    $pending = [Collections.Generic.Queue[string]]::new()
    if (Test-Path -LiteralPath $full -PathType Container) { $pending.Enqueue($full) }
    while ($pending.Count) {
        foreach ($item in Get-ChildItem -LiteralPath $pending.Dequeue() -Force) {
            if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Arborescence redirigée.' }
            if ($item.PSIsContainer) { $pending.Enqueue($item.FullName) }
        }
    }
}

function Write-InstallEvent([string]$Stage, [string]$Result) {
    $line = [ordered]@{ utc=[DateTime]::UtcNow.ToString('o'); operation='install'; product='V212'; stage=$Stage; result=$Result } | ConvertTo-Json -Compress
    if ($script:logWriter) { $script:logWriter.WriteLine($line); $script:logWriter.Flush() }
    Write-Information -MessageData $line -InformationAction Continue
}

$script:logWriter = $null
$stage = 'preflight'
$dest = Join-Path $env:ProgramFiles 'KermariaVPN\L3RelayActive'
$root = Join-Path $env:ProgramData 'KermariaVPN\L3RelayActive'
if ($ReuseExistingData) { $ProvisioningDirectory = $root }
try {
if ($LogPath) {
    Assert-LocalTree $LogPath
    foreach ($protected in @($dest, $root, $PSScriptRoot, [IO.Path]::GetFullPath($ProvisioningDirectory))) {
        if ($LogPath.Equals($protected, [StringComparison]::OrdinalIgnoreCase) -or
            $LogPath.StartsWith($protected.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) { throw 'Journal dans un répertoire produit ou de provisionnement.' }
    }
    $parentAcl = Get-Acl -LiteralPath ([IO.Path]::GetDirectoryName($LogPath))
    if (-not $parentAcl.AreAccessRulesProtected -or $parentAcl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin @('S-1-5-18','S-1-5-32-544')) { throw 'Répertoire du journal non protégé.' }
    foreach ($rule in $parentAcl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
        if ($rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference.Value -notin @('S-1-5-18','S-1-5-32-544')) { throw 'ACL du journal non fiable.' }
    }
    $stream = [IO.FileStream]::new($LogPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::Read)
    $script:logWriter = [IO.StreamWriter]::new($stream, [Text.UTF8Encoding]::new($false))
}
Write-InstallEvent $stage 'begin'
$name = 'KermariaVpnQuicL3Active'
if (Get-Service -Name $name -ErrorAction SilentlyContinue) { throw 'Le service existe déjà.' }
Assert-LocalTree $dest
Assert-LocalTree $root
if (Test-Path -LiteralPath $dest) { throw 'Programme déjà présent ; désinstallation ciblée préalable requise.' }
if ($ReuseExistingData) {
    if (-not (Test-Path -LiteralPath $root -PathType Container)) { throw 'Données à réutiliser absentes.' }
} elseif (Test-Path -LiteralPath $root) { throw 'Données déjà présentes ; réutilisation explicite requise.' }
Assert-LocalTree $PSScriptRoot
$stage = 'package_validation'
Write-InstallEvent $stage 'begin'
$manifest = ConvertFrom-Json -InputObject (Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot 'manifest.json'))
if ($manifest.Count -lt 7) { throw 'Manifeste incomplet.' }
$entries = @{}
foreach ($entry in $manifest) {
    if ([string]::IsNullOrWhiteSpace($entry.Path) -or $entry.Path -match '[:/]' -or
        [IO.Path]::IsPathRooted($entry.Path) -or $entry.Path -match '(^|[\\/])\.\.?([\\/]|$)' -or
        $entry.SHA256 -notmatch '^[0-9A-Fa-f]{64}$') { throw 'Chemin ou empreinte de manifeste invalide.' }
    $file = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot $entry.Path))
    if (-not $file.StartsWith($PSScriptRoot + '\', [StringComparison]::OrdinalIgnoreCase) -or $entries.ContainsKey($file)) { throw 'Entrée ambiguë.' }
    $entries[$file] = $entry.SHA256
    if ((Get-FileHash -Algorithm SHA256 -LiteralPath $file).Hash -ne $entry.SHA256) { throw "Empreinte incorrecte : $($entry.Path)" }
}
foreach ($fileName in @('source.json','Install.ps1','Uninstall.ps1','Admin.ps1',
        'Kermaria.QuicServiceL3Active.exe','Kermaria.QuicServiceL3Active.dll','kvp-server-active.exe')) {
    if (-not $entries.ContainsKey((Join-Path $PSScriptRoot $fileName))) { throw 'Composant obligatoire absent du manifeste.' }
}
foreach ($file in Get-ChildItem -LiteralPath $PSScriptRoot -Recurse -Force -File) {
    if ($file.FullName -ine (Join-Path $PSScriptRoot 'manifest.json') -and -not $entries.ContainsKey($file.FullName)) { throw 'Fichier du paquet non revendiqué.' }
}
$packageSource = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot 'source.json') | ConvertFrom-Json
if ($packageSource.schema -ne 1 -or $packageSource.mode -cne 'ACTIVE_CANDIDATE' -or
    $packageSource.source_commit -cnotmatch '^[0-9a-f]{40}$' -or $packageSource.signer_thumbprint -ne $TrustedCodeSignerThumbprint) { throw 'Identité du paquet invalide.' }
foreach ($nameFile in @('Install.ps1','Uninstall.ps1','Admin.ps1',
        'Kermaria.QuicServiceL3Active.exe','Kermaria.QuicServiceL3Active.dll','kvp-server-active.exe')) {
    $signature = Get-AuthenticodeSignature -LiteralPath (Join-Path $PSScriptRoot $nameFile)
    if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Thumbprint -ne $TrustedCodeSignerThumbprint) {
        throw "Signature ou signataire invalide : $nameFile"
    }
}
# Vérification en lecture seule avant toute création de dossier ou de service.
$stage = 'provision_validation'
Write-InstallEvent $stage 'begin'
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
if ($ReuseExistingData) { $required += @('kvp-server-active.exe','stdout.log','stderr.log','admin-audit.jsonl') }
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
if ($config.organization -cnotmatch '^[A-Za-z0-9_.-]{1,128}$' -or $config.mode -cne 'ACTIVE_CANDIDATE' -or
    $config.schema -cne 'kermaria-quic-l3-active-v1' -or $config.binarySha256 -notmatch '^[0-9A-Fa-f]{64}$') { throw 'Configuration active invalide.' }
if ($ReuseExistingData) {
    if ((Get-FileHash -LiteralPath (Join-Path $root 'kvp-server-active.exe') -Algorithm SHA256).Hash -ne $config.binarySha256) { throw 'Ancien relais non conforme à sa configuration.' }
} elseif ($config.binarySha256 -ne $entries[(Join-Path $PSScriptRoot 'kvp-server-active.exe')]) { throw 'Relais et configuration non concordants.' }
$verifyArgs = @('--verify-provision') + @('server.der','server-key.der','client-ca.der','client.crl','policy.json','policy.sig','policy-public.bin' | ForEach-Object { if($_ -eq 'client.crl' -and $config.crlPath){Assert-LocalTree $config.crlPath;$config.crlPath}else{Join-Path $provision.FullName $_} }) + @([string]$config.organization)
$verifyOutput = & (Join-Path $PSScriptRoot 'kvp-server-active.exe') @verifyArgs 2>$null
if ($LASTEXITCODE -ne 0) { throw 'Validation cryptographique du provisionnement échouée.' }
try { $verify = $verifyOutput | ConvertFrom-Json } catch { throw 'Réponse de validation invalide.' }
if ($verify.mode -cne 'verify-provision' -or $verify.valid -cne $true) { throw 'Validation cryptographique du provisionnement refusée.' }
Write-InstallEvent $stage 'valid'
$verifyOutput = $null
$verify = $null
$stage = 'copy_payload'
Write-InstallEvent $stage 'begin'
New-Item -ItemType Directory -Path $dest | Out-Null
& icacls.exe $dest /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' 2>$null | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'ACL produit non appliquée.' }
Get-ChildItem -LiteralPath $PSScriptRoot -Force | Copy-Item -Destination $dest -Recurse
if ($ReuseExistingData) {
    $stage = 'reuse_data'
    Write-InstallEvent $stage 'begin'
    # Le service est absent. Préparer les deux fichiers sous la DACL existante ;
    # conserver les anciens fichiers comme preuves protégées en cas d'interruption.
    $reuseId = [guid]::NewGuid().ToString('N')
    $newRelay = Join-Path $root ('.relay-' + $reuseId + '.tmp')
    $newConfig = Join-Path $root ('.config-' + $reuseId + '.tmp')
    $oldRelay = Join-Path $root ('.relay-' + $reuseId + '.bak')
    $oldConfig = Join-Path $root ('.config-' + $reuseId + '.bak')
    $relayPath = Join-Path $root 'kvp-server-active.exe'
    $configPath = Join-Path $root 'service.json'
    Copy-Item -LiteralPath (Join-Path $dest 'kvp-server-active.exe') -Destination $newRelay
    $config.binarySha256 = $entries[(Join-Path $PSScriptRoot 'kvp-server-active.exe')]
    [IO.File]::WriteAllText($newConfig, ($config | ConvertTo-Json -Depth 8), [Text.UTF8Encoding]::new($false))
    [IO.File]::Replace($newRelay, $relayPath, $oldRelay)
    try { [IO.File]::Replace($newConfig, $configPath, $oldConfig) }
    catch {
        # Le pin précédent reste en place si son remplacement a échoué.
        [IO.File]::Replace($oldRelay, $relayPath, $null)
        throw
    }
    Write-InstallEvent $stage 'valid'
} else {
New-Item -ItemType Directory -Path $root | Out-Null
& icacls.exe $root /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' 2>$null | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'ACL données non appliquée.' }
$required = @('service.json','server.der','server-key.der','client-ca.der','client.crl','policy.json','policy.sig','policy-public.bin','journal-key.bin','policy-state')
foreach ($file in $required) { $source = Join-Path $ProvisioningDirectory $file; if (-not (Test-Path -LiteralPath $source -PathType Leaf)) { throw "Fichier de provisionnement absent : $file" }; Copy-Item -LiteralPath $source -Destination (Join-Path $root $file) }
Copy-Item -LiteralPath (Join-Path $dest 'kvp-server-active.exe') -Destination (Join-Path $root 'kvp-server-active.exe')
foreach ($log in @('stdout.log','stderr.log','admin-audit.jsonl')) { New-Item -ItemType File -Path (Join-Path $root $log) | Out-Null }
# Copied files can carry source ACLs; force inheritance from the protected root.
& icacls.exe (Join-Path $root '*') /reset /T /C 2>$null | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'ACL des fichiers de données non appliquée.' }
}

$exe = Join-Path $dest 'Kermaria.QuicServiceL3Active.exe'
$stage = 'scm_create'
Write-InstallEvent $stage 'begin'
New-Service -Name $name -BinaryPathName ('"' + $exe + '"') -DisplayName 'Kermaria VPN QUIC L3 actif candidat' -StartupType Automatic -ErrorAction Stop | Out-Null
$stage = 'scm_verify'
Write-InstallEvent $stage 'begin'
$created = Get-CimInstance Win32_Service -Filter "Name='$name'" -ErrorAction Stop
if ($created.StartName -ne 'LocalSystem' -or $created.StartMode -ne 'Auto' -or
    -not [string]::Equals($created.PathName, ('"' + $exe + '"'), [StringComparison]::OrdinalIgnoreCase)) { throw 'Identité, chemin ou démarrage SCM incorrect.' }
Write-InstallEvent 'complete' 'success'
Write-Output 'Service installé en démarrage automatique avec données provisionnées ; démarrage immédiat non demandé.'
} catch {
    try { Write-InstallEvent $stage 'failed' } catch { }
    throw "Installation V212 échouée à l'étape $stage ; état partiel à examiner, aucun nettoyage automatique."
} finally {
    if ($script:logWriter) { $script:logWriter.Dispose(); $script:logWriter = $null }
}
