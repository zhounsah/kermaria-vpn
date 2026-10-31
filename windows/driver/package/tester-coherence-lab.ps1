# LAB_ONLY : vérifications statiques bornées, sans WDK, signature ni installation.
[CmdletBinding()]
param(
    [string]$Project,
    [string]$Inx
)
$ErrorActionPreference = 'Stop'
if (-not $Project) { $Project = Join-Path $PSScriptRoot '..\KermariaVpnLab.vcxproj' }
if (-not $Inx) { $Inx = Join-Path $PSScriptRoot 'KermariaVpnLab.inx' }
[xml]$projectXml = Get-Content -LiteralPath $Project -Raw
$ns = [System.Xml.XmlNamespaceManager]::new($projectXml.NameTable)
$ns.AddNamespace('m', 'http://schemas.microsoft.com/developer/msbuild/2003')
$target = $projectXml.SelectSingleNode('//m:TargetName', $ns).InnerText
if ($target -notmatch '^[A-Za-z0-9_-]+$') { throw 'TargetName absent ou non littéral.' }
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
"LAB_ONLY : $($sources.Count) sources projet présentes ; cohérence littérale INX/projet vérifiée. Aucun paquet ni signature validé."
