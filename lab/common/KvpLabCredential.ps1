# Local operator credential for isolated Windows LAB guests. Never dot-source on a guest or on Hyper-V.
function Get-KvpLabVaultPath {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    if ($env:COMPUTERNAME -ine 'RDC-07' -or $identity.Name -ine 'HOME\zhounsah') {
        throw 'Coffre DPAPI réservé à la session opérateur autorisée sur RDC-07.'
    }
    $project = Join-Path ([Environment]::GetFolderPath('MyDocuments')) 'Dev/Kermaria VPN'
    Join-Path $project '.lab-credentials'
}

function Assert-KvpLabVaultItem {
    param([string]$Path, [switch]$Directory)
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if ($item.PSIsContainer -ne $Directory.IsPresent) { throw 'Type de fichier de coffre inattendu.' }
    for ($entry = $item; $null -ne $entry; $entry = $(if ($entry -is [IO.FileInfo]) { $entry.Directory } else { $entry.Parent })) {
        if ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Chemin de coffre redirigé.' }
    }
    $owner = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop
    $foreign = $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | Where-Object {
        $_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Value -notin @($owner, 'S-1-5-18')
    }
    if (($Directory -and -not $acl.AreAccessRulesProtected) -or $foreign -or
        $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne $owner) {
        throw 'Propriétaire ou droits du coffre inattendus.'
    }
}

function Get-KvpLabGuestCredential {
    param(
        [Parameter(Mandatory)][ValidatePattern('^[A-Za-z0-9][A-Za-z0-9-]{0,14}$')][string]$ComputerName,
        [switch]$Pending
    )
    if ($ComputerName -notlike 'KVP-*') { throw 'Nom invité LAB attendu.' }
    $vault = Get-KvpLabVaultPath
    Assert-KvpLabVaultItem $vault -Directory
    $fileName = if ($Pending) { 'KvpLabAdmin.pending.cred.xml' } else { 'KvpLabAdmin.cred.xml' }
    $path = Join-Path $vault $fileName
    Assert-KvpLabVaultItem $path
    $stored = Import-Clixml -LiteralPath $path -ErrorAction Stop
    if ($stored -isnot [pscredential] -or $stored.UserName -cne 'KvpLabAdmin' -or $stored.Password.Length -eq 0) {
        throw 'Référence DPAPI KvpLabAdmin invalide.'
    }
    [pscredential]::new("$ComputerName\KvpLabAdmin", $stored.Password)
}
