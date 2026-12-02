#requires -Version 7.2
[CmdletBinding()]
param([string]$TapMsi)
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'CloneGuards.ps1')
$root=(Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '../..')).Path
$client=Join-Path $root 'Releases/Client/1.0.17/LAB_ONLY/run-fde2f19596cb4bb88cf61af5045e1cce/Kermaria-VPN-Client-1.0.17-win-x64-LAB_ONLY.msi'
$clientEvidence=Assert-CloneStrictMsi $client
$manifest=Read-CloneManifest (Join-Path (Split-Path -Parent $client) 'manifest.json')
$tap=[pscustomobject]@{available=$false;state='NOT_PROVIDED'}
if($TapMsi){
    $item=Get-Item -LiteralPath $TapMsi -Force
    if($item.Name -cne 'OpenVPN-2.7.8-I002-amd64.msi'){throw 'Nom du MSI TAP différent.'}
    $signed=Assert-CloneLabSignature $item.FullName $script:CloneTapHash '' '(^|, )CN=OpenVPN'
    $i=New-Object -ComObject WindowsInstaller.Installer;$db=$i.OpenDatabase($item.FullName,0)
    $v=$db.OpenView('SELECT `Feature`,`Feature_Parent` FROM `Feature`');$null=$v.Execute()
    try{$features=@();while($record=$v.Fetch()){$features+=,[pscustomobject]@{name=$record.StringData(1);parent=$record.StringData(2)}}}finally{$null=$v.Close()}
    if(@($features|Where-Object {$_.name -ceq 'Drivers'}).Count -ne 1 -or
       @($features|Where-Object {$_.name -ceq 'Drivers.TAPWindows6' -and $_.parent -ceq 'Drivers'}).Count -ne 1){throw 'Fonctionnalités TAP différentes.'}
    $tap=[pscustomobject]@{available=$true;state='VERIFIED_LOCAL_ONLY';sha256=$signed.sha256;signature=$signed.signature;signer=$signed.signer}
}
[pscustomobject]@{utc=[DateTimeOffset]::UtcNow.ToString('o');scope='LOCAL_ONLY';client=$clientEvidence;clientCondition='ComputerName = "KVP-P0-CLONE1"';sourceCommit=$manifest.source_commit;manifestFiles=@($manifest.files).Count;tap=$tap;identityGeneralization='PENDING_HUMAN';transfer='NOT_RUN';install='NOT_RUN';verdict='BLOCKED'} | ConvertTo-Json -Depth 6
