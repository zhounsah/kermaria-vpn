[CmdletBinding()]
param([switch]$RemoveData, [string]$LogPath)
$ErrorActionPreference = 'Stop'

function Assert-LocalTree([string]$Path) {
    $full = [IO.Path]::GetFullPath($Path)
    if ($Path -cne $full -or $full -notmatch '^[A-Za-z]:\\' -or $full.Substring(3).Contains(':') -or
        [IO.DriveInfo]::new([IO.Path]::GetPathRoot($full)).DriveType -ne 'Fixed') { throw 'Chemin local fixe requis.' }
    for ($current = $full; $current; $current = [IO.Path]::GetDirectoryName($current)) {
        if (Test-Path -LiteralPath $current) {
            if ((Get-Item -LiteralPath $current -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Chemin redirigé.' }
        }
    }
    $pending = [Collections.Generic.Queue[string]]::new()
    if (Test-Path -LiteralPath $full -PathType Container) { $pending.Enqueue($full) }
    while ($pending.Count) {
        foreach ($item in Get-ChildItem -LiteralPath $pending.Dequeue() -Force) {
            if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Arborescence redirigée.' }
            if ($item.PSIsContainer) { $pending.Enqueue($item.FullName) }
        }
    }
}

function Assert-ProtectedDirectory([string]$Path, [switch]$Tree) {
    $allowed = @('S-1-5-18','S-1-5-32-544')
    $items = @((Get-Item -LiteralPath $Path -Force))
    if ($Tree) { $items += @(Get-ChildItem -LiteralPath $Path -Recurse -Force) }
    foreach ($item in $items) {
        $acl = Get-Acl -LiteralPath $item.FullName
        if (($item.FullName -eq $Path -and -not $acl.AreAccessRulesProtected) -or
            $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $allowed) { throw 'Propriété ou protection non fiable.' }
        foreach ($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
            if ($rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference.Value -notin $allowed) { throw 'ACL non fiable.' }
        }
    }
}

function Write-UninstallEvent([string]$Stage, [string]$Result) {
    $line = [ordered]@{ utc=[DateTime]::UtcNow.ToString('o'); operation='uninstall'; product='V212'; stage=$Stage; result=$Result } | ConvertTo-Json -Compress
    if ($script:logWriter) { $script:logWriter.WriteLine($line); $script:logWriter.Flush() }
    Write-Information -MessageData $line -InformationAction Continue
}

function Assert-ServiceOwner($Service, [string]$ExpectedImage) {
    if ($Service -and ($Service.Name -cne 'KermariaVpnQuicL3Active' -or $Service.StartName -cne 'LocalSystem' -or
        -not [string]::Equals($Service.PathName, $ExpectedImage, [StringComparison]::OrdinalIgnoreCase))) { throw 'Propriété SCM ambiguë.' }
}

$script:logWriter = $null
$stage = 'preflight'
$name = 'KermariaVpnQuicL3Active'
$program = Join-Path $env:ProgramFiles 'KermariaVPN\L3RelayActive'
$data = Join-Path $env:ProgramData 'KermariaVPN\L3RelayActive'
$expectedImage = '"' + (Join-Path $program 'Kermaria.QuicServiceL3Active.exe') + '"'
try {
    if ($LogPath) {
        Assert-LocalTree $LogPath
        foreach ($protected in @($program, $data, $PSScriptRoot)) {
            if ($LogPath.Equals($protected, [StringComparison]::OrdinalIgnoreCase) -or
                $LogPath.StartsWith($protected.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) { throw 'Journal dans un répertoire produit.' }
        }
        Assert-ProtectedDirectory ([IO.Path]::GetDirectoryName($LogPath))
        $stream = [IO.FileStream]::new($LogPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::Read)
        $script:logWriter = [IO.StreamWriter]::new($stream, [Text.UTF8Encoding]::new($false))
    }
    Write-UninstallEvent $stage 'begin'
    # Toutes les vérifications de propriété précèdent le premier effet SCM.
    Assert-LocalTree $program
    Assert-LocalTree $data
    $service = Get-CimInstance Win32_Service -Filter "Name='$name'" -ErrorAction Stop
    Assert-ServiceOwner $service $expectedImage
    if (-not (Test-Path -LiteralPath $program) -and -not (Test-Path -LiteralPath $data) -and -not $service) {
        Write-UninstallEvent 'complete' 'already_absent'
        return
    }
    if (-not (Test-Path -LiteralPath $program -PathType Container) -or
        -not (Test-Path -LiteralPath $data -PathType Container)) { throw 'Identité partielle ; reprise coordonnée requise.' }
    Assert-ProtectedDirectory $program -Tree
    Assert-ProtectedDirectory $data -Tree
    $stage = 'package_identity'
    Write-UninstallEvent $stage 'begin'
    $source = Get-Content -Raw -LiteralPath (Join-Path $program 'source.json') | ConvertFrom-Json
    if ($source.schema -ne 1 -or $source.mode -cne 'ACTIVE_CANDIDATE' -or
        $source.source_commit -cnotmatch '^[0-9a-f]{40}$' -or $source.signer_thumbprint -notmatch '^[0-9A-Fa-f]{40}$') { throw 'Identité source invalide.' }
    $manifest = ConvertFrom-Json -InputObject (Get-Content -Raw -LiteralPath (Join-Path $program 'manifest.json'))
    if ($manifest.Count -lt 7) { throw 'Manifeste incomplet.' }
    $entries = @{}
    foreach ($entry in $manifest) {
        if ([string]::IsNullOrWhiteSpace($entry.Path) -or $entry.Path -match '[:/]' -or
            [IO.Path]::IsPathRooted($entry.Path) -or $entry.Path -match '(^|[\\/])\.\.?([\\/]|$)' -or
            $entry.SHA256 -notmatch '^[0-9A-Fa-f]{64}$') { throw 'Entrée de manifeste invalide.' }
        $file = [IO.Path]::GetFullPath((Join-Path $program $entry.Path))
        if (-not $file.StartsWith($program + '\', [StringComparison]::OrdinalIgnoreCase) -or $entries.ContainsKey($file)) { throw 'Entrée ambiguë.' }
        $entries[$file] = $entry.SHA256
        if ((Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash -ne $entry.SHA256) { throw 'Manifeste non conforme aux fichiers installés.' }
    }
    $signedFiles = @('Install.ps1','Uninstall.ps1','Admin.ps1','Kermaria.QuicServiceL3Active.exe','Kermaria.QuicServiceL3Active.dll','kvp-server-active.exe')
    foreach ($fileName in @('source.json') + $signedFiles) {
        if (-not $entries.ContainsKey((Join-Path $program $fileName))) { throw 'Identité ou composant absent du manifeste.' }
    }
    foreach ($file in Get-ChildItem -LiteralPath $program -Recurse -Force -File) {
        if ($file.FullName -ine (Join-Path $program 'manifest.json') -and -not $entries.ContainsKey($file.FullName)) { throw 'Fichier installé non revendiqué par le manifeste.' }
    }
    foreach ($fileName in $signedFiles) {
        $signature = Get-AuthenticodeSignature -LiteralPath (Join-Path $program $fileName)
        if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Thumbprint -ne $source.signer_thumbprint) { throw 'Signature du produit invalide.' }
    }
    # L'outil exécuté doit correspondre à ce paquet installé et à son signataire.
    $selfSignature = Get-AuthenticodeSignature -LiteralPath $PSCommandPath
    if ($selfSignature.Status -ne 'Valid' -or $selfSignature.SignerCertificate.Thumbprint -ne $source.signer_thumbprint -or
        (Get-FileHash -LiteralPath $PSCommandPath -Algorithm SHA256).Hash -ne $entries[(Join-Path $program 'Uninstall.ps1')]) { throw 'Désinstallateur différent du paquet installé.' }
    $stage = 'data_identity'
    Write-UninstallEvent $stage 'begin'
    $config = Get-Content -Raw -LiteralPath (Join-Path $data 'service.json') | ConvertFrom-Json
    if ($config.mode -cne 'ACTIVE_CANDIDATE' -or $config.schema -cne 'kermaria-quic-l3-active-v1' -or
        $config.organization -cnotmatch '^[A-Za-z0-9_.-]{1,128}$' -or $config.binarySha256 -notmatch '^[0-9A-Fa-f]{64}$' -or
        $config.binarySha256 -ne $entries[(Join-Path $program 'kvp-server-active.exe')] -or
        (Get-FileHash -LiteralPath (Join-Path $data 'kvp-server-active.exe') -Algorithm SHA256).Hash -ne $config.binarySha256) { throw 'Identité des données invalide.' }
    Write-UninstallEvent 'ownership' 'valid'

    $stage = 'scm_stop'
    $service = Get-CimInstance Win32_Service -Filter "Name='$name'" -ErrorAction Stop
    Assert-ServiceOwner $service $expectedImage
    if ($service) {
        Write-UninstallEvent $stage 'begin'
        $controller = Get-Service -Name $name -ErrorAction Stop
        if ($controller.Status -ne 'Stopped') {
            Stop-Service -Name $name -ErrorAction Stop
            $controller.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(60))
        }
        $stage = 'scm_delete'
        Write-UninstallEvent $stage 'begin'
        $service = Get-CimInstance Win32_Service -Filter "Name='$name'" -ErrorAction Stop
        Assert-ServiceOwner $service $expectedImage
        if ($service -and $service.State -ne 'Stopped') { throw 'Arrêt SCM non confirmé.' }
        if ($service) {
            & sc.exe delete $name 2>$null | Out-Null
            if ($LASTEXITCODE -ne 0) { throw 'Suppression SCM échouée.' }
        }
        $controller.Dispose()
        if (Get-CimInstance Win32_Service -Filter "Name='$name'" -ErrorAction Stop) { throw 'Suppression SCM non confirmée ; dossiers conservés.' }
    }
    $stage = 'remove_program'
    Write-UninstallEvent $stage 'begin'
    Assert-LocalTree $program
    Assert-LocalTree $data
    Assert-ProtectedDirectory $program -Tree
    Assert-ProtectedDirectory $data -Tree
    # Vérifier les deux cibles avant toute suppression de répertoire.
    if ($RemoveData) {
        $stage = 'remove_data'
        Write-UninstallEvent $stage 'begin'
        Remove-Item -LiteralPath $data -Recurse -Force -ErrorAction Stop
    }
    $stage = 'remove_program'
    Remove-Item -LiteralPath $program -Recurse -Force -ErrorAction Stop
    Write-UninstallEvent 'complete' $(if ($RemoveData) { 'removed_with_data' } else { 'data_preserved' })
    if ($RemoveData) { Write-Output 'Service, programme et données V212 supprimés.' }
    else { Write-Output 'Service et programme V212 supprimés ; configuration, identités et journaux conservés.' }
} catch {
    try { Write-UninstallEvent $stage 'failed' } catch { }
    throw "Désinstallation V212 refusée ou interrompue à l'étape $stage ; aucun nettoyage supplémentaire."
} finally {
    if ($script:logWriter) { $script:logWriter.Dispose(); $script:logWriter = $null }
}
