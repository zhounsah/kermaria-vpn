param([Parameter(Mandatory)][string]$Msi,[Parameter(Mandatory)][string]$Output)
$ErrorActionPreference='Stop'
# Offline database inspection only: never invokes Windows Installer actions.
$installer=New-Object -ComObject WindowsInstaller.Installer
$database=$installer.OpenDatabase([IO.Path]::GetFullPath($Msi),0)
function Read-Table([string]$Query,[string[]]$Columns){
 $view=$database.OpenView($Query);[void]$view.Execute()
 try { $rows=@();while($record=$view.Fetch()){$row=[ordered]@{};for($index=0;$index -lt $Columns.Length;$index++){$row[$Columns[$index]]=$record.StringData($index+1)};$rows+=,[pscustomobject]$row};return $rows } finally { [void]$view.Close() }
}
$properties=@(Read-Table 'SELECT `Property`, `Value` FROM `Property`' @('property','value'))
$files=@(Read-Table 'SELECT `File`, `FileName`, `FileSize`, `Version` FROM `File`' @('id','name','bytes','version'))
$services=@(Read-Table 'SELECT `ServiceInstall`, `Name`, `StartType` FROM `ServiceInstall`' @('id','name','startType'))
$serviceControl=@(Read-Table 'SELECT `Name`, `Event` FROM `ServiceControl`' @('name','event'))
$signature=Get-AuthenticodeSignature -LiteralPath $Msi
$result=[ordered]@{schema='kermaria-offline-msi-inspection-v1';file=[IO.Path]::GetFileName($Msi);bytes=(Get-Item -LiteralPath $Msi).Length;sha256=(Get-FileHash -LiteralPath $Msi).Hash;authenticodeStatus=$signature.Status.ToString();signerThumbprint=$signature.SignerCertificate.Thumbprint;properties=@($properties|Where-Object {$_.property -in @('ProductName','ProductVersion','ProductCode','UpgradeCode','Manufacturer','ALLUSERS')});fileCount=$files.Count;files=$files;services=$services;serviceControl=$serviceControl;installationPerformed=$false;testsPerformed=$false}
$result|ConvertTo-Json -Depth 7|Set-Content -LiteralPath $Output -Encoding utf8
[ordered]@{file=$result.file;bytes=$result.bytes;sha256=$result.sha256;signature=$result.authenticodeStatus;fileCount=$files.Count;services=$services}|ConvertTo-Json -Depth 4
