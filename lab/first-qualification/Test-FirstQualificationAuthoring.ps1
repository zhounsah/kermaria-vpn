$ErrorActionPreference='Stop'
$root=(Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$directory=Join-Path $root ('.codex/first-qualification-source/'+[guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $directory|Out-Null
$package=Join-Path $root 'windows/msi/production-client/Package.wxs'
$prodGuard=Join-Path $root 'shared/production-migration/Guard/ProductionGuard.cs'
$beforePackage=(Get-FileHash $package).Hash;$beforeGuard=(Get-FileHash $prodGuard).Hash
$inputPayload=Join-Path $directory 'source-payload.wxs'
[IO.File]::WriteAllText($inputPayload,'<Wix xmlns="http://wixtoolset.org/schemas/v4/wxs"><Fragment><Component Id="fixture" Guid="AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA" Directory="INSTALLFOLDER"><File Source="fixture.dll" /></Component></Fragment></Wix>')
& (Join-Path $PSScriptRoot 'New-FirstQualificationAuthoring.ps1') -OutputPath (Join-Path $directory 'Package.wxs') -PayloadWxs $inputPayload -PayloadOutputPath (Join-Path $directory 'Payload.wxs')|Out-Null
[xml]$derived=Get-Content (Join-Path $directory 'Package.wxs') -Raw
[xml]$original=Get-Content $package -Raw
[xml]$payload=Get-Content (Join-Path $directory 'Payload.wxs') -Raw
$ns=[Xml.XmlNamespaceManager]::new($derived.NameTable);$ns.AddNamespace('w','http://wixtoolset.org/schemas/v4/wxs')
if($derived.SelectSingleNode('//w:Package',$ns).UpgradeCode -eq $original.SelectSingleNode('//w:Package',$ns).UpgradeCode){throw 'Families overlap'}
if($derived.SelectSingleNode('//w:CustomAction[@Id="FirstQualificationGuardCheck"]',$ns).BinaryRef -cne 'FirstQualificationGuardBinary'){throw 'Independent guard missing'}
if(@($derived.SelectNodes('//w:ServiceControl[@Start]',$ns)).Count -ne 0 -or @($derived.SelectNodes('//w:ServiceInstall',$ns)|Where-Object {$_.Start -notin @('demand','disabled')}).Count){throw 'Component stage could start or auto-start data'}
$oldGuids=@($original.SelectNodes('//w:Component',$ns)|ForEach-Object Guid)
if(@($derived.SelectNodes('//w:Component',$ns)|Where-Object {$_.Guid -in $oldGuids}).Count -or $payload.OuterXml.Contains('AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA')){throw 'Component identities shared with production'}
if((Get-FileHash $package).Hash -cne $beforePackage -or (Get-FileHash $prodGuard).Hash -cne $beforeGuard){throw 'Production source changed'}
"PASS isolated authoring, all component namespaces separated, stopped/manual services and unchanged production guard/package; no MSI built or installed. Outputs retained: $directory"
