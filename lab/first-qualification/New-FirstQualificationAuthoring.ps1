[CmdletBinding()]
param([Parameter(Mandatory)][string]$OutputPath,[Parameter(Mandatory)][string]$PayloadWxs,[Parameter(Mandatory)][string]$PayloadOutputPath)
$ErrorActionPreference='Stop'
$root=(Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$output=[IO.Path]::GetFullPath($OutputPath)
if(-not $output.StartsWith((Join-Path $root '.codex')+'\',[StringComparison]::OrdinalIgnoreCase) -or (Test-Path -LiteralPath $output)){throw 'Fresh project-local authoring output required'}
$payloadOutput=[IO.Path]::GetFullPath($PayloadOutputPath)
if(-not $payloadOutput.StartsWith((Join-Path $root '.codex')+'\',[StringComparison]::OrdinalIgnoreCase) -or (Test-Path -LiteralPath $payloadOutput) -or $payloadOutput -ieq $output){throw 'Fresh separate project-local payload authoring required'}
$source=Join-Path $root 'windows/msi/production-client/Package.wxs'
$before=(Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash
[xml]$xml=Get-Content -LiteralPath $source -Raw
$ns=[Xml.XmlNamespaceManager]::new($xml.NameTable);$ns.AddNamespace('w','http://wixtoolset.org/schemas/v4/wxs')
$package=$xml.SelectSingleNode('//w:Package',$ns)
# Separate artifact family. Product label remains neutral; scope is in receipts.
$package.SetAttribute('UpgradeCode','A9CA49B6-1565-53DC-9F59-744532BD64EC')
$binary=$xml.SelectSingleNode('//w:Binary[@Id="ProductionGuardBinary"]',$ns)
$binary.SetAttribute('Id','FirstQualificationGuardBinary');$binary.SetAttribute('SourceFile','$(var.FirstQualificationGuardExe)')
$action=$xml.SelectSingleNode('//w:CustomAction[@Id="ProductionGuardCheck"]',$ns)
$action.SetAttribute('Id','FirstQualificationGuardCheck');$action.SetAttribute('BinaryRef','FirstQualificationGuardBinary')
# Exact same bound argument contract; the distinct guard refuses both PROD
# names and production receipts. No bool property disables any guard.
$step=$xml.SelectSingleNode('//w:InstallExecuteSequence/w:Custom[@Action="ProductionGuardCheck"]',$ns)
$step.SetAttribute('Action','FirstQualificationGuardCheck')
# Component bootstrap registers real payload/services but cannot auto-start any
# saved Always On profile. A separate data authorization is needed afterwards.
foreach($service in $xml.SelectNodes('//w:ServiceInstall',$ns)){if($service.GetAttribute('Start') -ne 'disabled'){$service.SetAttribute('Start','demand')}}
foreach($control in $xml.SelectNodes('//w:ServiceControl',$ns)){$control.RemoveAttribute('Start')}
function Separate-Components([xml]$document){
 $manager=[Xml.XmlNamespaceManager]::new($document.NameTable);$manager.AddNamespace('w','http://wixtoolset.org/schemas/v4/wxs')
 foreach($component in $document.SelectNodes('//w:Component',$manager)){
 $hash=[Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes('KERMARIA-FIRST-QUALIFICATION-ONLY:'+ $component.GetAttribute('Guid')))
 $bytes=$hash[0..15];$bytes[7]=($bytes[7] -band 15) -bor 80;$bytes[8]=($bytes[8] -band 63) -bor 128
 $component.SetAttribute('Guid',([guid]::new([byte[]]$bytes)).ToString().ToUpperInvariant())
 }
}
Separate-Components $xml
[xml]$payload=Get-Content -LiteralPath $PayloadWxs -Raw
Separate-Components $payload
if($xml.OuterXml.Contains('RemoveExistingProducts') -or $xml.OuterXml.Contains('ProgramData')){throw 'Unexpected destructive authoring'}
$xml.Save($output)
$payload.Save($payloadOutput)
if((Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash -cne $before){throw 'Production authoring changed'}
'Distinct first-qualification authoring prepared. No MSI built/signed/installed; production guard and authoring unchanged.'
