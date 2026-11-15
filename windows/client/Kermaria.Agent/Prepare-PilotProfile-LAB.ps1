# Crée un nouveau répertoire de profils : aucune modification de service, registre ou pilote.
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$SourceJson,
    [Parameter(Mandatory=$true)][string]$NewDirectory,
    [Parameter(Mandatory=$true)][ValidatePattern('^[0-9a-fA-F]{64}$')][string]$ExpectedSha256
)
$ErrorActionPreference = 'Stop'
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Exécuter avec un jeton administrateur élevé.' }
if ($NewDirectory -cnotmatch '^[A-Za-z]:\\') { throw 'Destination locale absolue obligatoire.' }
$target = [IO.Path]::GetFullPath($NewDirectory)
if ([IO.Directory]::Exists($target) -or [IO.File]::Exists($target)) { throw 'Le répertoire de destination doit être nouveau.' }
$parent = [IO.Directory]::GetParent($target)
if ($null -eq $parent -or -not $parent.Exists -or (($parent.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0)) { throw 'Parent invalide.' }
$source = [IO.FileInfo]::new([IO.Path]::GetFullPath($SourceJson))
if (-not $source.Exists -or $source.Length -le 0 -or $source.Length -gt 65536 -or (($source.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0)) { throw 'Source invalide.' }
$bytes = [IO.File]::ReadAllBytes($source.FullName)
$sha = [Security.Cryptography.SHA256]::Create()
try { $actual = [BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-','') } finally { $sha.Dispose() }
if ($actual -cne $ExpectedSha256.ToUpperInvariant()) { throw 'Empreinte de la source incorrecte.' }
$json = [Text.UTF8Encoding]::new($false, $true).GetString($bytes)
$data = $json | ConvertFrom-Json
function Assert-Properties($value, [string[]]$names) {
    if ($null -eq $value) { throw 'Objet absent.' }
    $actual = @($value.PSObject.Properties.Name)
    if ($actual.Count -ne $names.Count -or @($actual | Where-Object { $_ -cnotin $names }).Count -ne 0) { throw 'Champs JSON incorrects.' }
}
Assert-Properties $data @('Version','Profiles')
if ($data.Version -ne 1 -or @($data.Profiles).Count -lt 1 -or @($data.Profiles).Count -gt 8) { throw 'Liste de profils invalide.' }
foreach ($profile in $data.Profiles) {
    $fields = @('Id','DisplayName','AuthorizedSids','Settings')
    if ($profile.PSObject.Properties.Name -ccontains 'CertificateDerBase64') { $fields += 'CertificateDerBase64' }
    Assert-Properties $profile $fields
    # Deux cles optionnelles, acceptees par le service : DEPLOYMENT_SCOPE
    # (politique de transport) et DRIVER_IDENTITY (paquet pilote installe).
    $settingsFields = @('LOCAL_IP','REMOTE_IP','REMOTE_PORT','LUID','INSTANCE_ID','MAC','ORGANIZATION','HUB','PORT','VLAN','SERVER_NAME','ROOT_SHA256','CLIENT_SHA256')
    foreach ($optional in @('DEPLOYMENT_SCOPE','DRIVER_IDENTITY')) {
        if ($profile.Settings.PSObject.Properties.Name -ccontains $optional) { $settingsFields += $optional }
    }
    Assert-Properties $profile.Settings $settingsFields
}
$system = [Security.Principal.SecurityIdentifier]::new('S-1-5-18')
$admins = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
$acl = [Security.AccessControl.DirectorySecurity]::new()
$acl.SetAccessRuleProtection($true,$false)
$acl.SetOwner($admins)
$inherit = [Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [Security.AccessControl.InheritanceFlags]::ObjectInherit
foreach ($sid in @($system,$admins)) {
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid,'FullControl',$inherit,'None','Allow'))
}
[IO.Directory]::CreateDirectory($target, $acl) | Out-Null
$file = Join-Path $target 'profiles.json'
$stream = [IO.File]::Open($file, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
try { $stream.Write($bytes,0,$bytes.Length) } finally { $stream.Dispose() }
$fileAcl = Get-Acl -LiteralPath $file
$fileAcl.SetOwner($admins)
Set-Acl -LiteralPath $file -AclObject $fileAcl
Write-Output "Profil créé : $file"
Write-Output 'Le service revalide le contenu, les ACL et tous les ancêtres au démarrage ; aucun service ou pilote modifié.'
