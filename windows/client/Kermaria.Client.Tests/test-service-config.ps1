$ErrorActionPreference = 'Stop'
$script = Join-Path $PSScriptRoot '..\service-lab.ps1'
$tokens = $null
$errors = $null
$tree = [System.Management.Automation.Language.Parser]::ParseFile((Resolve-Path $script), [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw 'Le script service-lab.ps1 ne peut pas être analysé.' }
$commands = @($tree.FindAll({ param($node) $node -is [System.Management.Automation.Language.CommandAst] -and $node.GetCommandName() -eq 'sc.exe' }, $true))
$recovery = @($commands | Where-Object { $_.Extent.Text -match '^&\s+sc\.exe\s+(failure|failureflag)\b' })
if ($recovery.Count -ne 0) { throw 'Reprise automatique interdite tant que le drainage noyau est non qualifié.' }
$text = Get-Content -Raw -LiteralPath $script
if ($text -notmatch 'if\s*\(\$existing\)\s*\{\s*throw' -or $text -notmatch 'New-Service[^\r\n]+-StartupType\s+Manual') {
    throw 'Le service doit être nouveau et démarré manuellement.'
}
$sidFunction = @($tree.FindAll({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Assert-UnrestrictedServiceSid' }, $true))
if ($sidFunction.Count -ne 1) { throw 'Contrôle du SID absent ou ambigu.' }
. ([scriptblock]::Create($sidFunction[0].Extent.Text))
function Get-ItemPropertyValue { param($LiteralPath, $Name, $ErrorAction) if ($script:missing) { throw 'missing' }; return $script:sidType }
foreach ($value in 0, 1, 3) {
    $script:sidType = $value; $script:missing = $false; $passed = $true
    try { Assert-UnrestrictedServiceSid 'KermariaVpnLabAgent' } catch { $passed = $false }
    if ($passed -ne ($value -eq 1)) { throw "Contrôle SID inattendu pour $value." }
}
$script:missing = $true; $passed = $true
try { Assert-UnrestrictedServiceSid 'KermariaVpnLabAgent' } catch { $passed = $false }
if ($passed) { throw 'SID absent accepté.' }
$start = $text.Substring($text.IndexOf("'Start' {"), $text.IndexOf("'Stop' {") - $text.IndexOf("'Start' {"))
$guardAt = $start.IndexOf('Assert-UnrestrictedServiceSid $name')
if ($guardAt -lt 0 -or $start.IndexOf('Start-Service') -lt $guardAt) { throw 'Démarrage sans vérification préalable du SID.' }
'OK : installation manuelle et garde SID unrestricted ; registre et SCM simulés.'
