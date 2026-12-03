[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'KvpLabCredential.ps1')

$vault = Get-KvpLabVaultPath
$path = Join-Path $vault 'KvpLabAdmin.cred.xml'
if (-not (Test-Path -LiteralPath $vault)) {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    for ($entry = Get-Item -LiteralPath (Split-Path -Parent $vault); $null -ne $entry; $entry = $entry.Parent) {
        if ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Parent du coffre redirigé.' }
    }
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetOwner($identity.User)
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($sid in @($identity.User, [Security.Principal.SecurityIdentifier]::new('S-1-5-18'))) {
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            $sid, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
    }
    if ($PSVersionTable.PSEdition -eq 'Desktop') {
        [IO.Directory]::CreateDirectory($vault, $acl) | Out-Null
    } else {
        [IO.FileSystemAclExtensions]::Create([IO.DirectoryInfo]::new($vault), $acl)
    }
}
Assert-KvpLabVaultItem $vault -Directory

$created = $false
$migrated = $false
$oldVault = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'KermariaQualification-LAB'
$oldPath = Join-Path $oldVault 'KvpLabAdmin.cred.xml'
if (Test-Path -LiteralPath $oldPath) {
    if (Test-Path -LiteralPath $path) { throw 'Deux références DPAPI présentes. Choix opérateur requis.' }
    Assert-KvpLabVaultItem $oldVault -Directory
    Assert-KvpLabVaultItem $oldPath
    $oldResolved = (Resolve-Path -LiteralPath $oldPath).ProviderPath
    $newResolved = (Resolve-Path -LiteralPath $vault).ProviderPath
    if ($oldResolved -ine [IO.Path]::GetFullPath($oldPath) -or $newResolved -ine [IO.Path]::GetFullPath($vault)) {
        throw 'Chemin de migration inattendu.'
    }
    Move-Item -LiteralPath $oldResolved -Destination (Join-Path $newResolved 'KvpLabAdmin.cred.xml') -ErrorAction Stop
    $migrated = $true
}
if (-not (Test-Path -LiteralPath $path)) {
    $bytes = [byte[]]::new(32)
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    $password = [Security.SecureString]::new()
    try {
        $rng.GetBytes($bytes)
        foreach ($character in 'Aa1!'.ToCharArray()) { $password.AppendChar($character) }
        $alphabet = '0123456789ABCDEF'
        foreach ($value in $bytes) {
            $password.AppendChar($alphabet[$value -shr 4])
            $password.AppendChar($alphabet[$value -band 15])
        }
        $password.MakeReadOnly()
        [pscredential]::new('KvpLabAdmin', $password) |
            Export-Clixml -LiteralPath $path -NoClobber -ErrorAction Stop
        $created = $true
    } finally {
        [Array]::Clear($bytes, 0, $bytes.Length)
        $rng.Dispose()
        $password.Dispose()
    }
}

# Verify DPAPI round-trip without emitting the PSCredential.
$verified = Get-KvpLabGuestCredential -ComputerName 'KVP-P0-SERVER'
try {
    [pscustomobject]@{ Reference = $path; Created = $created; Migrated = $migrated; DpapiRead = 'Verified'; Account = 'KvpLabAdmin' }
} finally {
    $verified.Password.Dispose()
}
