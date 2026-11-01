# LAB_ONLY : contrôle hors ligne de la structure d'un inventaire déjà exporté.
# Aucun accès Hyper-V, aucune création, aucune modification réseau.
[CmdletBinding()]
param([Parameter(Mandatory)][string]$Path)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$fullPath = [IO.Path]::GetFullPath($Path)
if ($fullPath.StartsWith('\\')) { throw 'Un fichier local est requis.' }
$root = [IO.Path]::GetPathRoot($fullPath)
if (-not $root -or ([IO.DriveInfo]::new($root)).DriveType -eq [IO.DriveType]::Network) {
    throw 'Un lecteur local est requis.'
}
$file = Get-Item -LiteralPath $fullPath -Force
if ($file.PSIsContainer -or $file.Extension -ine '.json' -or $file.Length -gt 1MB -or
    ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw 'Inventaire JSON local ordinaire de 1 Mio maximum requis.'
}
$plan = Get-Content -LiteralPath $file.FullName -Raw | ConvertFrom-Json
if ($plan.Mode -cne 'LAB_ONLY_READ_ONLY') { throw 'Mode LAB_ONLY_READ_ONLY requis.' }
$captured = [DateTimeOffset]::MinValue
$timestamp = if ($plan.ObservedAt -is [DateTime]) {
    $plan.ObservedAt.ToString('o', [Globalization.CultureInfo]::InvariantCulture)
} else { [string]$plan.ObservedAt }
if ($timestamp -cnotmatch '(Z|[+-][0-9]{2}:[0-9]{2})$' -or
    -not [DateTimeOffset]::TryParse($timestamp, [Globalization.CultureInfo]::InvariantCulture,
        [Globalization.DateTimeStyles]::RoundtripKind, [ref]$captured)) {
    throw 'Horodatage du relevé absent ou invalide.'
}
$roles = @($plan.ProposedVms)
if ($roles.Count -ne 3) { throw 'Trois rôles de laboratoire sont requis.' }
function Get-Role([string]$name) {
    $found = @($roles | Where-Object { $_.Name -ceq $name })
    if ($found.Count -ne 1) { throw "Rôle absent ou dupliqué : $name" }
    return $found[0]
}
$a = Get-Role 'KVP-P10-CLIENT-A'
$b = Get-Role 'KVP-P10-CLIENT-B'
$server = Get-Role 'KVP-P10-SERVER'
foreach ($role in @($a, $b, $server)) {
    if ($role.ExistingVm -isnot [bool] -or $role.ExistingFolder -isnot [bool] -or
        $role.ExistingVm -or $role.ExistingFolder) {
        throw "Collision ou état inconnu dans le relevé : $($role.Name)"
    }
    foreach ($field in @('Cpu', 'RamGiB', 'VhdGiB')) {
        if ($role.$field -isnot [ValueType] -or $role.$field -is [bool] -or
            [double]::IsNaN([double]$role.$field) -or [double]::IsInfinity([double]$role.$field) -or
            [double]$role.$field -le 0) {
            throw "Ressource absente ou invalide : $($role.Name)/$field"
        }
    }
}
$switches = @($plan.ProposedSwitches)
if ($switches.Count -ne 2 -or @($switches.Name | Select-Object -Unique).Count -ne 2) {
    throw 'Deux noms de commutateurs distincts sont requis.'
}
foreach ($switch in $switches) {
    if ($switch.Name -cnotmatch '^vSwitch-KVP-P10-[AB]$' -or $switch.Existing -isnot [bool] -or $switch.Existing) {
        throw 'Commutateur proposé inattendu, existant ou inconnu dans le relevé.'
    }
}
$aSwitch = @($a.Switches); $bSwitch = @($b.Switches); $serverSwitch = @($server.Switches)
if ($aSwitch.Count -ne 1 -or $bSwitch.Count -ne 1 -or $serverSwitch.Count -ne 2 -or
    $aSwitch[0] -cne 'vSwitch-KVP-P10-A' -or $bSwitch[0] -cne 'vSwitch-KVP-P10-B' -or
    $serverSwitch[0] -cne $aSwitch[0] -or $serverSwitch[1] -cne $bSwitch[0]) {
    throw 'Attaches proposées incohérentes : A, B et serveur doivent correspondre aux deux segments.'
}
function Parse-Control([string]$value) {
    if ($value -cnotmatch '^([0-9]{1,3}(?:\.[0-9]{1,3}){3})/24$') { throw "Adresse de contrôle invalide : $value" }
    $parsed = $null
    if (-not [Net.IPAddress]::TryParse($Matches[1], [ref]$parsed) -or
        $parsed.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork) {
        throw "Adresse IPv4 invalide : $value"
    }
    $octets = $parsed.GetAddressBytes()
    if ($parsed.ToString() -cne $Matches[1] -or $octets[0] -ne 198 -or
        $octets[1] -notin @(18,19) -or $octets[3] -in @(0,255)) {
        throw "Adresse hors 198.18.0.0/15 ou adresse réseau/diffusion : $value"
    }
    [pscustomobject]@{ Address = $parsed.ToString(); Segment = "$($octets[0]).$($octets[1]).$($octets[2])" }
}
$aIp = Parse-Control ([string]$a.ControlIp)
$bIp = Parse-Control ([string]$b.ControlIp)
$serverIps = @(([string]$server.ControlIp).Split(','))
if ($serverIps.Count -ne 2) { throw 'Deux adresses serveur sont requises.' }
$sA = Parse-Control $serverIps[0]; $sB = Parse-Control $serverIps[1]
if ($aIp.Segment -cne $sA.Segment -or $bIp.Segment -cne $sB.Segment -or
    $aIp.Segment -ceq $bIp.Segment -or @($aIp.Address,$bIp.Address,$sA.Address,$sB.Address | Select-Object -Unique).Count -ne 4) {
    throw 'Sous-réseaux ou adresses de contrôle incohérents.'
}
[pscustomobject]@{
    Mode = 'LAB_ONLY_OFFLINE'
    InventorySHA256 = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash
    InventoryObservedAt = $captured.ToString('o')
    ProposedStructure = 'COHERENTE_DANS_LE_FICHIER'
    SegmentA = $aIp.Segment + '.0/24'
    SegmentB = $bIp.Segment + '.0/24'
    RuntimeIsolation = 'NON_DEMONTREE'
    VmCreationAuthorization = 'NON_ETABLIE'
    DriverInstallationAuthorization = 'NON_ETABLIE'
    MissingEvidence = @('UUID et attaches réelles', 'routes et absence de bridge/NAT', 'Secure Boot et HVCI',
        'licences et checkpoints', 'paquet signé accepté', 'captures et absence de chemin direct')
}
