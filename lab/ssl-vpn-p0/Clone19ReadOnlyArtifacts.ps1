#requires -Version 7.2
[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'CloneGuards.ps1')
. (Join-Path $PSScriptRoot 'Clone19Guards.ps1')
$root=(Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '../..')).Path
$release=Join-Path $root 'Releases/Client/1.0.19/LAB_ONLY/run-2963690653924db082a4aad76623c2fb'
$msi=Join-Path $release 'Kermaria-VPN-Client-1.0.19-win-x64-LAB_ONLY.msi'
$client=Assert-Clone19StrictMsi $msi
$manifest=Read-Clone19Manifest (Join-Path $release 'manifest.json')
[pscustomobject]@{utc=[DateTimeOffset]::UtcNow.ToString('o');scope='LOCAL_ONLY';client=$client;
    productCode='{836CCF89-15B4-4758-A818-BDD5C0518BD3}';productVersion='1.0.19';
    clientCondition='ComputerName = "KVP-P0-CLONE1"';sourceCommit=$manifest.source_commit;manifestFiles=@($manifest.files).Count;
    identityGeneralization='PENDING_HUMAN';transfer='NOT_RUN';install='NOT_RUN';verdict='BLOCKED'} | ConvertTo-Json -Depth 6
