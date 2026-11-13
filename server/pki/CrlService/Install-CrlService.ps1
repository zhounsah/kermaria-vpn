# Installation préparée pour une cible explicitement autorisée ; ce fichier n'est pas exécuté par le build.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Executable,
    [Parameter(Mandatory)][string]$CrlPath,
    [Parameter(Mandatory)][string]$IssuerCertificatePath,
    [Parameter(Mandatory)][string]$IssuerSha256,
    [Parameter(Mandatory)][string]$CheckpointPath,
    [Parameter(Mandatory)][string]$ListenUrl,
    [Parameter(Mandatory)][string]$Route,
    [ValidateRange(1,8760)][int]$RenewWarningHours = 24,
    [ValidateRange(5,3600)][int]$PollSeconds = 300,
    [switch]$RenewEnabled,
    [string]$RenewExecutable,
    [string]$RenewStatePath,
    [switch]$RunAsLocalSystem,
    [ValidatePattern('^[A-Za-z0-9_-]{1,128}$')][string]$ServiceName = 'KermariaVpnCrlCandidate',
    [switch]$StartAfterInstall
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$serviceName = $ServiceName
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Une session administrateur est requise.' }
if (Get-Service -Name $serviceName -ErrorAction SilentlyContinue) { throw 'Service déjà présent : aucune modification implicite.' }
foreach ($path in @($Executable, $CrlPath, $IssuerCertificatePath, $CheckpointPath)) {
    if (-not [IO.Path]::IsPathFullyQualified($path)) { throw 'Tous les chemins doivent être absolus.' }
}
if (-not (Test-Path -LiteralPath $Executable -PathType Leaf) -or [IO.Path]::GetExtension($Executable) -ine '.exe') { throw 'Exécutable Windows autonome introuvable.' }
if (-not (Test-Path -LiteralPath $IssuerCertificatePath -PathType Leaf)) { throw 'Certificat public émetteur introuvable.' }
if ($IssuerSha256 -notmatch '^[0-9a-fA-F]{64}$') { throw 'Empreinte SHA-256 invalide.' }
$uri = $null
if (-not [Uri]::TryCreate($ListenUrl, [UriKind]::Absolute, [ref]$uri) -or $uri.Scheme -ne 'http' -or $uri.AbsolutePath -ne '/' -or $uri.Query -or $uri.Fragment -or $uri.UserInfo) { throw 'URL HTTP invalide.' }
if (-not $Route.StartsWith('/') -or $Route -match '[{}?#%\s\\]') { throw 'Chemin HTTP invalide.' }
if ($RenewEnabled) {
    if (-not [IO.Path]::IsPathFullyQualified($RenewExecutable) -or -not [IO.Path]::IsPathFullyQualified($RenewStatePath) -or -not (Test-Path -LiteralPath $RenewExecutable -PathType Leaf)) { throw 'Chemins absolus valides requis pour le renouvellement.' }
}
$configPath = [IO.Path]::Combine([IO.Path]::GetDirectoryName($Executable), 'appsettings.json')
if (Test-Path -LiteralPath $configPath) { throw 'Configuration existante : aucune modification implicite.' }
$config = @{
    Urls = $ListenUrl
    Crl = @{
        Path = $CrlPath; IssuerCertificatePath = $IssuerCertificatePath; IssuerSha256 = $IssuerSha256.ToUpperInvariant()
        CheckpointPath = $CheckpointPath; ServiceName = $serviceName
        Route = $Route; RenewWarningHours = $RenewWarningHours; PollSeconds = $PollSeconds; RenewEnabled = [bool]$RenewEnabled
        RenewExecutable = $RenewExecutable; RenewStatePath = $RenewStatePath
    }
} | ConvertTo-Json -Depth 4
$file = [IO.File]::Open($configPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
try {
    $bytes = [Text.UTF8Encoding]::new($false).GetBytes($config)
    $file.Write($bytes, 0, $bytes.Length)
    $file.Flush($true)
} finally { $file.Dispose() }
try {
    $acl = [Security.AccessControl.FileSecurity]::new()
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($sid in @('S-1-5-18', 'S-1-5-32-544')) {
        $rule = [Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new($sid), 'FullControl', 'Allow')
        $acl.AddAccessRule($rule)
    }
    $read = [Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new('S-1-5-19'), 'ReadAndExecute', 'Allow')
    $acl.AddAccessRule($read)
    Set-Acl -LiteralPath $configPath -AclObject $acl
    $serviceAccount = if ($RunAsLocalSystem) { 'LocalSystem' } else { 'NT AUTHORITY\LocalService' }
    & sc.exe create $serviceName 'binPath=' ('"' + $Executable + '"') 'start=' 'auto' 'obj=' $serviceAccount 'DisplayName=' 'Kermaria VPN V213 CRL'
    if ($LASTEXITCODE -ne 0) { throw "Création SCM échouée : $LASTEXITCODE." }
    & sc.exe failure $serviceName 'reset=' '86400' 'actions=' 'restart/60000/restart/60000/restart/60000'
    if ($LASTEXITCODE -ne 0) { throw "Configuration de reprise SCM échouée : $LASTEXITCODE." }
    if ($StartAfterInstall) { Start-Service -Name $serviceName }
    Write-Output 'Service préparé. Vérifier identité, ACL, configuration, journal et état SCM sur la cible autorisée.'
} catch {
    throw "Installation incomplète : conserver et inventorier service et configuration avant toute reprise. $($_.Exception.Message)"
}
