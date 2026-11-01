# LAB_ONLY : vérifications statiques bornées, sans WDK, signature ni installation.
[CmdletBinding()]
param(
    [string]$Project,
    [string]$Inx,
    [switch]$LabDataCandidate
)
$ErrorActionPreference = 'Stop'
if (-not $Project) { $Project = Join-Path $PSScriptRoot '..\KermariaVpnLab.vcxproj' }
if (-not $Inx) { $Inx = Join-Path $PSScriptRoot 'KermariaVpnLab.inx' }
[xml]$projectXml = Get-Content -LiteralPath $Project -Raw
$ns = [System.Xml.XmlNamespaceManager]::new($projectXml.NameTable)
$ns.AddNamespace('m', 'http://schemas.microsoft.com/developer/msbuild/2003')
$targets = @($projectXml.SelectNodes('//m:TargetName', $ns))
$baseTargets = @($targets | Where-Object { -not $_.GetAttribute('Condition') })
$conditionalTargets = @($targets | Where-Object { $_.GetAttribute('Condition') })
if ($baseTargets.Count -ne 1) { throw 'TargetName standard ambigu ou absent.' }
$target = $baseTargets[0].InnerText
if ($target -notmatch '^[A-Za-z0-9_-]+$') { throw 'TargetName absent ou non littéral.' }
if ($conditionalTargets.Count -gt 0) {
    $expectedCondition = "'`$(KvpLabDataCandidate)' == 'true'"
    if ($conditionalTargets.Count -ne 1 -or $conditionalTargets[0].GetAttribute('Condition') -cne $expectedCondition -or
        $conditionalTargets[0].InnerText -cne 'KermariaVpnLabDataCandidate' -or
        $target -cne 'KermariaVpnLabScaffold') {
        throw 'TargetName conditionnel candidat inattendu ou ambigu.'
    }
}
if ($LabDataCandidate) { throw 'LAB_ONLY : candidat de données non empaquetable avec cet INX standard.' }
$driverDir = Split-Path -Parent (Resolve-Path -LiteralPath $Project).Path
$sources = @($projectXml.SelectNodes('//m:ClCompile[@Include]', $ns))
if ($sources.Count -eq 0) { throw 'Aucun fichier C dans le projet.' }
foreach ($source in $sources) {
    $name = $source.GetAttribute('Include')
    if ($name -notmatch '^[A-Za-z0-9_-]+\.c$' -or -not (Test-Path -LiteralPath (Join-Path $driverDir $name) -PathType Leaf)) { throw "Source projet absente ou inattendue : $name" }
}
$infText = Get-Content -LiteralPath $Inx -Raw
$checks = @{
    RootIdentity = '(?im)^%AdapterName%=Adapter\.Install,ROOT\\KERMARIAVPNLAB\s*$'
    VirtualAdapter = '(?im)^Characteristics=0x1\s*$'
    ExcludeSelection = '(?im)^ExcludeFromSelect=ROOT\\KERMARIAVPNLAB\s*$'
    Lockdown = '(?im)^PnpLockdown=1\s*$'
    Catalog = '(?im)^CatalogFile=KermariaVpnLab\.cat\s*$'
    ServiceBinding = '(?im)^HKR,Ndi,Service,0,"KermariaVpnLab"\s*$'
    ServiceInstall = '(?im)^AddService=KermariaVpnLab,0x00000002,Service\.Install\s*$'
    BinaryPath = '(?im)^ServiceBinary=%13%\\' + [regex]::Escape($target) + '\.sys\s*$'
    BinarySource = '(?im)^' + [regex]::Escape($target) + '\.sys=1\s*$'
    BinaryCopy = '(?im)^' + [regex]::Escape($target) + '\.sys\s*$'
}
foreach ($entry in $checks.GetEnumerator()) {
    if (-not [regex]::IsMatch($infText, $entry.Value)) { throw "Contrôle statique échoué : $($entry.Key)" }
}
"LAB_ONLY : $($sources.Count) sources projet présentes ; cohérence littérale INX/projet en mode standard seulement. Aucun binaire candidat, paquet ni signature validé."
