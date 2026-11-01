# LAB_ONLY : contrôle statique des modes, sans lancer WDK ni créer de paquet.
$ErrorActionPreference = 'Stop'
$driver = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$project = Join-Path $driver 'KermariaVpnLab.vcxproj'
$tester = Join-Path $driver 'package\tester-coherence-lab.ps1'
$badInf = Join-Path $driver 'package\tests\incoherent-sys.inx'
[xml]$xml = Get-Content -LiteralPath $project -Raw
$ns = [System.Xml.XmlNamespaceManager]::new($xml.NameTable)
$ns.AddNamespace('m', 'http://schemas.microsoft.com/developer/msbuild/2003')
$expectedCondition = "'`$(KvpLabDataCandidate)' == 'true'"
$targets = @($xml.SelectNodes('//m:TargetName', $ns))
$normal = @($targets | Where-Object { -not $_.GetAttribute('Condition') })
$candidate = @($targets | Where-Object { $_.GetAttribute('Condition') -ceq $expectedCondition })
if ($normal.Count -ne 1 -or $normal[0].InnerText -cne 'KermariaVpnLabScaffold' -or
    $candidate.Count -ne 1 -or $candidate[0].InnerText -cne 'KermariaVpnLabDataCandidate') {
    throw 'Les deux noms de sortie ne sont pas strictement séparés.'
}
foreach ($name in @('IntDir','OutDir')) {
    $nodes = @($xml.SelectNodes("//m:$name", $ns) | Where-Object { $_.ParentNode.GetAttribute('Condition') -ceq $expectedCondition })
    if ($nodes.Count -ne 1 -or $nodes[0].InnerText -notmatch 'LAB_ONLY_CANDIDATE') { throw "Répertoire $name candidat absent." }
    $children = @($xml.DocumentElement.ChildNodes | Where-Object { $_.NodeType -eq [System.Xml.XmlNodeType]::Element })
    $cppProps = @($children | Where-Object { $_.LocalName -eq 'Import' -and $_.GetAttribute('Project') -eq '$(VCTargetsPath)\Microsoft.Cpp.props' })
    if ($cppProps.Count -ne 1 -or [array]::IndexOf($children, $nodes[0].ParentNode) -le [array]::IndexOf($children, $cppProps[0])) {
        throw "Répertoire $name candidat défini avant Microsoft.Cpp.props."
    }
}
$guard = $xml.SelectSingleNode('//m:Target[@Name="KvpVerifyCandidateIsolation"]', $ns)
if ($null -eq $guard -or $guard.GetAttribute('BeforeTargets') -ne 'PrepareForBuild' -or
    @($guard.SelectNodes('m:Error', $ns)).Count -lt 3) { throw 'Garde de séparation du build candidat absent.' }
$defs = @($xml.SelectNodes('//m:PreprocessorDefinitions', $ns) | Where-Object { $_.GetAttribute('Condition') -ceq $expectedCondition })
if ($defs.Count -ne 1 -or $defs[0].InnerText -notmatch 'KVP_LAB_DATA_CANDIDATE=1' -or
    $defs[0].InnerText -notmatch 'KVP_LAB_CANDIDATE_ISOLATED=1') { throw 'Marqueurs candidats absents.' }
$inf = Get-Content -LiteralPath (Join-Path $driver 'package\KermariaVpnLab.inx') -Raw
if ($inf -notmatch 'KermariaVpnLabScaffold\.sys' -or $inf -match 'KermariaVpnLabDataCandidate\.sys') {
    throw 'INX incohérent avec le binaire standard.'
}
& $tester | Out-Null
try { & $tester -LabDataCandidate | Out-Null; throw 'Candidat accepté à tort.' }
catch { if ($_.Exception.Message -notmatch 'non empaquetable') { throw } }
try { & $tester -Inx $badInf | Out-Null; throw 'Fixture INX incohérente acceptée.' }
catch { if ($_.Exception.Message -notmatch 'Contrôle statique échoué') { throw } }
'LAB_ONLY : séparation statique des noms/répertoires et refus paquet candidat vérifiés.'
