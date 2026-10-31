$ErrorActionPreference = 'Stop'
$script = Join-Path $PSScriptRoot '..\service-lab.ps1'
$tokens = $null
$errors = $null
$tree = [System.Management.Automation.Language.Parser]::ParseFile((Resolve-Path $script), [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw 'Le script service-lab.ps1 ne peut pas être analysé.' }
$commands = @($tree.FindAll({ param($node) $node -is [System.Management.Automation.Language.CommandAst] -and $node.GetCommandName() -eq 'sc.exe' }, $true))
$failure = @($commands | Where-Object { $_.Extent.Text -match '^&\s+sc\.exe\s+failure\s+\$name\s+reset=\s+86400\s+actions=\s+restart/5000/restart/30000$' })
$flag = @($commands | Where-Object { $_.Extent.Text -match '^&\s+sc\.exe\s+failureflag\s+\$name\s+1$' })
if ($failure.Count -ne 1 -or $flag.Count -ne 1 -or $flag[0].Extent.StartOffset -le $failure[0].Extent.StartOffset) { throw 'Configuration de reprise attendue absente ou désordonnée.' }
$text = Get-Content -Raw -LiteralPath $script
$flagTail = $text.Substring($flag[0].Extent.EndOffset)
if ($flagTail -notmatch '^\s*\|\s*Out-Null\s*\r?\n\s*if\s*\(\$LASTEXITCODE\s+-ne\s+0\)\s*\{\s*throw') { throw 'Le code de retour failureflag ne provoque pas une erreur explicite.' }
'OK : configuration statique failure/failureflag et contrôle du code de retour ; aucun SCM exécuté.'
