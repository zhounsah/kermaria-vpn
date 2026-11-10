<#
.SYNOPSIS
  Crée un PBK individuel pour une campagne Kermaria VPN dans un invité QEMU de laboratoire.
.DESCRIPTION
  Exécution manuelle dans l'invité Windows uniquement. Aucun tunnel n'est démarré.
  Un profil temporaire est créé dans le PBK de l'utilisateur courant, copié dans
  un répertoire de campagne protégé, puis supprimé du PBK utilisateur.
  Utiliser un compte de laboratoire dont le PBK ne contient aucun autre profil.
  Les certificats et le service d'identité doivent être provisionnés séparément.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('ikev2','l2tp_ipsec')][string]$Protocol,
    [Parameter(Mandatory)][string]$ServerName,
    [Parameter(Mandatory)][string]$ParentDirectory,
    [Parameter(Mandatory)][string]$ServiceSid,
    [Parameter(Mandatory)][ValidateSet('LAB_ONLY')][string]$ConfirmLab
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($ConfirmLab -cne 'LAB_ONLY') { throw 'Marque LAB_ONLY absente.' }
$computer = Get-CimInstance -ClassName Win32_ComputerSystem
if (!(($env:COMPUTERNAME -ceq 'KVP-NATIVE-LAB' -and ($computer.Manufacturer -match '(?i)QEMU' -or $computer.Model -match '(?i)QEMU')) -or ($env:COMPUTERNAME -ceq 'KVP-SPEED8-CLI' -and $computer.Manufacturer -ceq 'Microsoft Corporation' -and $computer.Model -ceq 'Virtual Machine'))) {
    throw 'Invité de laboratoire non identifié ; aucune configuration créée.'
}
$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Administrateur requis dans le laboratoire.' }
if ($ServerName -notmatch '^(?=.{3,253}$)(?!-)[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.(lab|test|example|invalid)$') {
    throw 'Nom DNS de laboratoire attendu, terminé par .lab, .test, .example ou .invalid.'
}
$service = [Security.Principal.SecurityIdentifier]::new($ServiceSid)
if ($service.Value -ne $ServiceSid -or $ServiceSid -in @('S-1-1-0','S-1-5-11','S-1-5-4')) { throw 'SID de service trop large ou invalide.' }
if ($ParentDirectory -notmatch '^[A-Za-z]:\\' -or $ParentDirectory.Substring(2).Contains(':')) {
    throw 'Répertoire parent local absolu requis.'
}
$parent = [IO.Path]::GetFullPath($ParentDirectory)
if (-not (Test-Path -LiteralPath $parent -PathType Container)) {
    throw 'Répertoire parent local préexistant requis.'
}
for ($node = [IO.DirectoryInfo]::new($parent); $null -ne $node; $node = $node.Parent) {
    if (($node.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'Point de réanalyse interdit.' }
}
$current = @(Get-VpnConnection -ErrorAction Stop)
if ($current.Count -ne 0) { throw 'Le PBK utilisateur de laboratoire doit être vide.' }
$campaign = [Guid]::NewGuid()
$campaignText = $campaign.ToString('N')
$entryName = "KVPN-LAB-$campaignText"
$destination = Join-Path $parent "KVPN-LAB-$campaignText"
$pbkPath = Join-Path $destination "KVPN-LAB-$campaignText.pbk"
if (Test-Path -LiteralPath $destination) { throw 'Collision de campagne.' }

$createdProfile = $false
$entryId = [Guid]::Empty
try {
    $null = New-Item -ItemType Directory -Path $destination
    $admins = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
    $system = [Security.Principal.SecurityIdentifier]::new('S-1-5-18')
    $folderAcl = [Security.AccessControl.DirectorySecurity]::new()
    $folderAcl.SetOwner($admins)
    $folderAcl.SetAccessRuleProtection($true, $false)
    foreach ($sid in @($admins, $system, $service)) {
        $rule = [Security.AccessControl.FileSystemAccessRule]::new($sid, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
        $null = $folderAcl.AddAccessRule($rule)
    }
    Set-Acl -LiteralPath $destination -AclObject $folderAcl
    $params = @{
        Name = $entryName; ServerAddress = $ServerName; EncryptionLevel = 'Required';
        SplitTunneling = $true; Force = $true; ErrorAction = 'Stop'
    }
    if ($Protocol -eq 'ikev2') { $params.TunnelType = 'Ikev2'; $params.AuthenticationMethod = 'MachineCertificate' }
    else { $params.TunnelType = 'L2tp'; $params.AuthenticationMethod = 'MSChapv2' }
    Add-VpnConnection @params | Out-Null
    $createdProfile = $true
    $entry = Get-VpnConnection -Name $entryName -ErrorAction Stop
    $entryId = [Guid]$entry.Guid
    if ($entryId -eq [Guid]::Empty -or -not $entry.SplitTunneling -or $entry.RememberCredential -or $entry.UseWinlogonCredential) {
        throw 'Propriétés du profil inattendues.'
    }
    if ($Protocol -eq 'l2tp_ipsec' -and $entry.L2tpIPsecAuth -ne 'Certificate') { throw 'Certificat IPsec L2TP requis.' }
    # Profil temporaire de l'utilisateur courant : ne pas utiliser AllUserConnection.
    # Group14 correspond à MODP 2048 ; aucun retour automatique à une politique plus faible.
    $ipsecPolicy = Set-VpnConnectionIPsecConfiguration -ConnectionName $entryName `
        -EncryptionMethod AES256 -IntegrityCheckMethod SHA256 -DHGroup Group14 `
        -CipherTransformConstants AES256 -AuthenticationTransformConstants SHA256128 `
        -PfsGroup None -Force -PassThru -ErrorAction Stop
    if ($null -eq $ipsecPolicy -or @($ipsecPolicy).Count -ne 1 -or
        "$($ipsecPolicy.EncryptionMethod)" -ne 'AES256' -or
        "$($ipsecPolicy.IntegrityCheckMethod)" -ne 'SHA256' -or
        "$($ipsecPolicy.DHGroup)" -ne 'Group14' -or
        "$($ipsecPolicy.CipherTransformConstants)" -ne 'AES256' -or
        "$($ipsecPolicy.AuthenticationTransformConstants)" -ne 'SHA256128' -or
        "$($ipsecPolicy.PfsGroup)" -ne 'None') {
        throw 'La politique IPsec retournée ne correspond pas aux paramètres requis.'
    }
    $source = Join-Path $env:APPDATA 'Microsoft\Network\Connections\Pbk\rasphone.pbk'
    $sections = @([regex]::Matches([IO.File]::ReadAllText($source), '(?m)^\[([^\]\r\n]+)\]\s*$'))
    if ($sections.Count -ne 1 -or $sections[0].Groups[1].Value -cne $entryName) {
        throw 'PBK utilisateur inattendu : export refusé.'
    }
    $sourceStream = [IO.File]::Open($source, 'Open', 'Read', 'Read')
    try {
        $destinationStream = [IO.File]::Open($pbkPath, 'CreateNew', 'Write', 'None')
        try { $sourceStream.CopyTo($destinationStream) } finally { $destinationStream.Dispose() }
    } finally { $sourceStream.Dispose() }
    $fileAcl = [Security.AccessControl.FileSecurity]::new()
    $fileAcl.SetOwner($admins)
    $fileAcl.SetAccessRuleProtection($true, $false)
    foreach ($sid in @($admins, $system, $service)) {
        $rule = [Security.AccessControl.FileSystemAccessRule]::new($sid, 'FullControl', 'Allow')
        $null = $fileAcl.AddAccessRule($rule)
    }
    Set-Acl -LiteralPath $pbkPath -AclObject $fileAcl
    # Windows defaults enable native retries. The service owns retries instead.
    $normalizer = Join-Path $PSScriptRoot 'Kermaria.NativeLab.exe'
    if (!(Test-Path -LiteralPath $normalizer)) { throw 'Outil de provisionnement LAB signé absent.' }
    & $normalizer --normalize-pbk $pbkPath $entryName $entryId $campaign | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Configuration des reprises RAS non confirmée.' }
    Set-Acl -LiteralPath $pbkPath -AclObject $fileAcl
    $sha256 = (Get-FileHash -LiteralPath $pbkPath -Algorithm SHA256).Hash
    [pscustomobject]@{
        Mode = 'LAB_ONLY'; Protocol = $Protocol; CampaignId = $campaign; EntryId = $entryId
        EntryName = $entryName; PhonebookPath = $pbkPath; PhonebookSha256 = $sha256
        ServerName = $ServerName; ServiceSid = $service.Value
    }
}
finally {
    if ($createdProfile) {
        $existing = Get-VpnConnection -Name $entryName -ErrorAction Stop
        if ([Guid]$existing.Guid -ne $entryId) { throw 'Identité du profil temporaire modifiée ; suppression refusée.' }
        Remove-VpnConnection -Name $entryName -Force -ErrorAction Stop | Out-Null
    }
}
