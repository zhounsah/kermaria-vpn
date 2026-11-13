param([Parameter(Mandatory)][string]$WixExe, [Parameter(Mandatory)][string]$WorkDirectory, [ValidateSet('ScheduleReboot','ForceReboot')][string]$Action='ScheduleReboot')
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '../../..')).Path
$out = [IO.Path]::GetFullPath($WorkDirectory)
if (Test-Path -LiteralPath $out) { throw 'Répertoire de test neuf requis' }
New-Item -ItemType Directory -Path (Join-Path $out 'payload/service'), (Join-Path $out 'payload/updater') -Force | Out-Null
Copy-Item -LiteralPath (Join-Path $root 'windows/client/Kermaria.Agent/bin/Debug/net10.0-windows/Kermaria.Agent.exe') -Destination (Join-Path $out 'payload/service/Kermaria.Agent.exe')
Copy-Item -LiteralPath (Join-Path $root 'windows/client/Kermaria.Update.Service/bin/Debug/net10.0-windows/Kermaria.Update.Service.exe') -Destination (Join-Path $out 'payload/updater/Kermaria.Update.Service.exe')
$payloadWxs = @'
<Wix xmlns="http://wixtoolset.org/schemas/v4/wxs"><Fragment><ComponentGroup Id="Payload"><Component Id="SyntheticPayload" Directory="INSTALLFOLDER" Guid="C5AA36D1-EA18-4EAC-8E80-0399A3317A23"><RegistryValue Root="HKLM" Key="Software\KermariaVPN\V213SyntheticBuild" Name="Test" Value="1" Type="integer" KeyPath="yes" /></Component></ComponentGroup></Fragment></Wix>
'@
[IO.File]::WriteAllText((Join-Path $out 'Payload.wxs'), $payloadWxs)
& (Join-Path $PSScriptRoot 'New-ClientQualificationWxs.ps1') -OriginalPackagePath (Join-Path $root 'windows/msi/active-l3/Package.wxs') -OutputPath (Join-Path $out 'Package.wxs')
$syntheticPackage = Join-Path $out 'Package.wxs'
$syntheticText = [IO.File]::ReadAllText($syntheticPackage).Replace('</Package>', '<Launch Condition="0" Message="Test synthétique : installation interdite." /></Package>')
[IO.File]::WriteAllText($syntheticPackage, $syntheticText)
$msi = Join-Path $out 'synthetic-do-not-install.msi'
& $WixExe build (Join-Path $out 'Package.wxs') (Join-Path $root 'windows/msi/active-l3/ActiveWizard.wxs') (Join-Path $out 'Payload.wxs') -ext 'WixToolset.UI.wixext/4.0.5' -loc (Join-Path $root 'windows/msi/prod-standby/fr-FR.wxl') -culture fr-FR -arch x64 -d 'MsiVersion=0.2.6' -d "PayloadDir=$out\payload" -d "UiAssetDirectory=$root\windows\msi\prod-standby\assets" -d "V213RebootInclude=$PSScriptRoot\Client$Action.wxi" -o $msi
if ($LASTEXITCODE -ne 0) { throw "Compilation WiX échouée : $LASTEXITCODE" }
$installer = New-Object -ComObject WindowsInstaller.Installer
$database = $installer.OpenDatabase($msi, 0)
$view = $database.OpenView("SELECT ``Action``, ``Condition``, ``Sequence`` FROM ``InstallExecuteSequence`` WHERE ``Action`` = '$Action'")
$view.Execute(); $record = $view.Fetch()
if ($null -eq $record -or $record.StringData(1) -ne $Action -or $null -ne $view.Fetch()) { throw 'Action reboot absente ou ambiguë' }
$sequence = $record.IntegerData(3)
if ($Action -eq 'ScheduleReboot' -and ($record.StringData(2) -ne 'NOT Installed' -or $sequence -le 6600)) { throw 'ScheduleReboot incohérent' }
if ($Action -eq 'ForceReboot') {
    if ($record.StringData(2) -ne 'NOT Installed AND NOT AFTERREBOOT' -or $sequence -le 1500 -or $sequence -ge 6600) { throw 'ForceReboot incohérent' }
    $execute = $database.OpenView('SELECT `Sequence` FROM `InstallExecuteSequence` WHERE `Action` = ''InstallExecute'''); $execute.Execute(); $executeRecord = $execute.Fetch()
    if ($null -eq $executeRecord -or $executeRecord.IntegerData(1) -ge $sequence) { throw 'InstallExecute absent avant ForceReboot' }
}
$guard = $database.OpenView('SELECT `Condition` FROM `LaunchCondition` WHERE `Condition` = ''0''')
$guard.Execute(); if ($null -eq $guard.Fetch()) { throw 'Blocage de la fixture synthétique absent' }
Write-Output 'PASS_CLIENT_WIX_FRAGMENT_BUILD_SYNTHETIC_NON_INSTALLABLE'
