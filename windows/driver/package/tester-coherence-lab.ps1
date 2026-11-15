# Vérifications statiques bornées, sans WDK, signature ni installation.
# Couvre les paquets LAB_ONLY et le paquet de production : chaque INX est
# confronté au TargetName que le projet déclare pour lui, puis les identités
# des paquets sont comparées entre elles.
[CmdletBinding()]
param(
    [string]$Project,
    [string]$Inx,
    [switch]$LabDataCandidate
)
$ErrorActionPreference = 'Stop'
if (-not $Project) { $Project = Join-Path $PSScriptRoot '..\KermariaVpnLab.vcxproj' }
[xml]$projectXml = Get-Content -LiteralPath $Project -Raw
$ns = [System.Xml.XmlNamespaceManager]::new($projectXml.NameTable)
$ns.AddNamespace('m', 'http://schemas.microsoft.com/developer/msbuild/2003')
$targets = @($projectXml.SelectNodes('//m:TargetName', $ns))
$baseTargets = @($targets | Where-Object { -not $_.GetAttribute('Condition') })
if ($baseTargets.Count -ne 1) { throw 'TargetName standard ambigu ou absent.' }
$declared = @($targets | ForEach-Object { $_.InnerText })
foreach ($name in $declared) {
    if ($name -notmatch '^[A-Za-z0-9_-]+$') { throw "TargetName non littéral : $name" }
}
if ($declared.Count -ne ($declared | Select-Object -Unique).Count) { throw 'TargetName dupliqué dans le projet.' }

# Contrat d'identité par paquet, indexé par le catalogue que l'INF revendique.
# Les trois paquets LAB_ONLY partagent volontairement le périphérique de
# laboratoire ; la production doit en être totalement disjointe.
$contract = @{
    'KermariaVpnLab.cat'                  = @{ Target='KermariaVpnLabScaffold';         Hardware='ROOT\KERMARIAVPNLAB'; Service='KermariaVpnLab';      Scope='LAB_ONLY' }
    'KermariaVpnLabDataTrial.cat'         = @{ Target='KermariaVpnLabDataTrial';        Hardware='ROOT\KERMARIAVPNLAB'; Service='KermariaVpnLab';      Scope='LAB_ONLY' }
    'KermariaVpnLabManagedDataTrial.cat'  = @{ Target='KermariaVpnLabManagedDataTrial'; Hardware='ROOT\KERMARIAVPNLAB'; Service='KermariaVpnLab';      Scope='LAB_ONLY' }
    'KermariaVpn.cat'                     = @{ Target='KermariaVpn';                    Hardware='ROOT\KERMARIAVPN';    Service='KermariaVpnAdapter';  Scope='PRODUCTION' }
}
if ($LabDataCandidate) { throw 'LAB_ONLY : candidat de données non empaquetable par ce contrôle statique.' }

$driverDir = Split-Path -Parent (Resolve-Path -LiteralPath $Project).Path
$sources = @($projectXml.SelectNodes('//m:ClCompile[@Include]', $ns))
if ($sources.Count -eq 0) { throw 'Aucun fichier C dans le projet.' }
foreach ($source in $sources) {
    $name = $source.GetAttribute('Include')
    if ($name -notmatch '^[A-Za-z0-9_-]+\.c$' -or -not (Test-Path -LiteralPath (Join-Path $driverDir $name) -PathType Leaf)) { throw "Source projet absente ou inattendue : $name" }
}

$files = if ($Inx) { @((Resolve-Path -LiteralPath $Inx).Path) }
         else { @(Get-ChildItem -LiteralPath $PSScriptRoot -Filter '*.inx' -File | Sort-Object Name | ForEach-Object { $_.FullName }) }
if ($files.Count -eq 0) { throw 'Aucun INX à vérifier.' }

$seen = @{}
foreach ($file in $files) {
    $infText = Get-Content -LiteralPath $file -Raw
    $catalog = [regex]::Match($infText, '(?im)^CatalogFile=(?<name>[A-Za-z0-9_.-]+)\s*$')
    if (-not $catalog.Success) { throw "CatalogFile absent : $file" }
    $catalogName = $catalog.Groups['name'].Value
    if (-not $contract.ContainsKey($catalogName)) { throw "Catalogue hors contrat : $catalogName" }
    $expected = $contract[$catalogName]
    $target = $expected.Target
    if ($declared -notcontains $target) { throw "TargetName absent du projet : $target" }
    $hardware = [regex]::Escape($expected.Hardware)
    $service = [regex]::Escape($expected.Service)
    $checks = [ordered]@{
        RootIdentity     = '(?im)^%AdapterName%=Adapter\.Install,' + $hardware + '\s*$'
        VirtualAdapter   = '(?im)^Characteristics=0x1\s*$'
        ExcludeSelection = '(?im)^ExcludeFromSelect=' + $hardware + '\s*$'
        Lockdown         = '(?im)^PnpLockdown=1\s*$'
        ServiceBinding   = '(?im)^HKR,Ndi,Service,0,"' + $service + '"\s*$'
        ServiceInstall   = '(?im)^AddService=' + $service + ',0x00000002,Service\.Install\s*$'
        BinaryPath       = '(?im)^ServiceBinary=%13%\\' + [regex]::Escape($target) + '\.sys\s*$'
        BinarySource     = '(?im)^' + [regex]::Escape($target) + '\.sys=1\s*$'
        BinaryCopy       = '(?im)^' + [regex]::Escape($target) + '\.sys\s*$'
    }
    foreach ($entry in $checks.GetEnumerator()) {
        if (-not [regex]::IsMatch($infText, $entry.Value)) { throw "Contrôle statique échoué sur $(Split-Path -Leaf $file) : $($entry.Key)" }
    }
    # Une identité de production ne doit jamais réutiliser un littéral de laboratoire.
    if ($expected.Scope -eq 'PRODUCTION' -and [regex]::IsMatch($infText, '(?im)^(?!;).*(LAB_ONLY|KERMARIAVPNLAB|KermariaVpnLab)')) {
        throw "Identité de laboratoire présente dans le paquet de production : $(Split-Path -Leaf $file)"
    }
    if ($expected.Scope -eq 'LAB_ONLY' -and [regex]::IsMatch($infText, '(?im)^ServiceBinary=%13%\\KermariaVpn\.sys\s*$')) {
        throw "Binaire de production référencé par un paquet de laboratoire : $(Split-Path -Leaf $file)"
    }
    if ($seen.ContainsKey($catalogName)) { throw "Catalogue dupliqué entre deux paquets : $catalogName" }
    $seen[$catalogName] = $target
}
if ($seen.Values.Count -ne ($seen.Values | Select-Object -Unique).Count) { throw 'Deux paquets partagent le même binaire.' }
"Cohérence statique : $($sources.Count) sources projet présentes ; $($files.Count) paquet(s) conformes au contrat d'identité. Aucun binaire, paquet, signature ni chargement validé."
