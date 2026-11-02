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
'OK : installation nouvelle et manuelle, aucune action de reprise configurée ; aucun SCM exécuté.'
