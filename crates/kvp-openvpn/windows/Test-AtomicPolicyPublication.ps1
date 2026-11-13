# SYNTHETIC : fichiers locaux sous target uniquement, aucune VM/politique réelle.
[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
$root=Join-Path $PSScriptRoot ('../target/atomic-policy-publication-'+[guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($root)
$current=Join-Path $root 'current.json';$next=Join-Path $root 'next.json'
[IO.File]::WriteAllText($current,'old');[IO.File]::WriteAllText($next,'new')
$nullFailure=$null
try{[IO.File]::Replace($next,$current,$null)}catch{$nullFailure=$_.Exception.GetBaseException().GetType().FullName}
$afterNull=[IO.File]::ReadAllText($current)
[IO.File]::WriteAllText($current,'old');[IO.File]::WriteAllText($next,'new')
[IO.File]::Replace($next,$current,[System.Management.Automation.Language.NullString]::Value)
if([IO.File]::ReadAllText($current) -cne 'new' -or (Test-Path -LiteralPath $next)){throw 'Atomic replacement failed'}
[pscustomobject]@{Kind='SYNTHETIC publication parameter test';PowerShellVersion=$PSVersionTable.PSVersion.ToString();NullArgumentFailure=$nullFailure;ContentAfterNullAttempt=$afterNull;NullStringReplacement='PASS';NativeTunnelProven=$false}
