$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot 'Install-Common.ps1')

function Expect-Refusal([scriptblock]$Action, [string]$Part) {
    try { & $Action; throw 'Action acceptée alors qu un refus était attendu.' }
    catch { if ($_.Exception.Message -notmatch $Part) { throw } }
}

$uuid = '11111111-2222-3333-4444-555555555555'
Assert-LabIdentity 'KVP-TEST-01' $uuid 'KVP-TEST-01' $uuid 'Microsoft Corporation' 'Virtual Machine'
Expect-Refusal { Assert-LabIdentity 'KVP-TEST-01' $uuid 'RDC-07' $uuid 'Microsoft Corporation' 'Virtual Machine' } 'Identité'
Expect-Refusal { Assert-LabIdentity 'KVP-TEST-01' $uuid 'KVP-TEST-01' 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee' 'Microsoft Corporation' 'Virtual Machine' } 'Identité'
Expect-Refusal { Assert-LabIdentity 'KVP-TEST-01' $uuid 'KVP-TEST-01' $uuid 'Other' 'Virtual Machine' } 'Identité'
Expect-Refusal { Assert-LabIdentity 'KVP-TEST-01' $uuid 'KVP-TEST-01' $uuid 'Microsoft Corporation' 'Other Model' } 'Identité'

$runtimes = @('Microsoft.NETCore.App 10.0.1 [C:\dotnet]', 'Microsoft.AspNetCore.App 10.0.1 [C:\dotnet]', 'Microsoft.WindowsDesktop.App 10.0.1 [C:\dotnet]')
Assert-RuntimeList $runtimes 'serveur'
Assert-RuntimeList $runtimes 'client'
Assert-ClientDriverInventory @([pscustomobject]@{ InstanceId='ROOT\DEVGEN\LAB'; Status='OK'; HardwareIds=@('ROOT\KERMARIAVPNLAB'); DriverVersion='0.0.1.4' })
Expect-Refusal { Assert-ClientDriverInventory @() } 'unique'
Expect-Refusal { Assert-ClientDriverInventory @([pscustomobject]@{ InstanceId='ROOT\DEVGEN\LAB'; Status='OK'; HardwareIds=@('ROOT\KERMARIAVPNLAB'); DriverVersion='0.0.1.3' }) } 'incompatible'
Expect-Refusal { Assert-ClientDriverInventory @([pscustomobject]@{ InstanceId='ROOT\DEVGEN\LAB'; Status='OK'; HardwareIds=@('ROOT\KERMARIAVPNLAB'); DriverVersion='0.0.1.4' },[pscustomobject]@{ InstanceId='ROOT\DEVGEN\LAB2'; Status='OK'; HardwareIds=@('ROOT\KERMARIAVPNLAB'); DriverVersion='0.0.1.4' }) } 'unique'
Expect-Refusal { Assert-RuntimeList @($runtimes[0]) 'serveur' } 'AspNetCore'
Expect-Refusal { Assert-RuntimeList @($runtimes[0]) 'client' } 'WindowsDesktop'
Expect-Refusal { Assert-RuntimeList @('Microsoft.NETCore.App 9.0.9 [C:\dotnet]') 'client' } 'NETCore'
Expect-Refusal { Assert-Ports @(5088,5088) } 'distincts'
Expect-Refusal { Assert-Ports @(80,5089) } 'plage'

$exe = 'C:\Program Files\Kermaria VPN LAB_ONLY\client\agent\Kermaria.Agent.exe'
$service = [pscustomobject]@{ Name='KermariaVpnLabAgent'; PathName=('"' + $exe + '" --service-lab'); StartName='LocalSystem'; ServiceType='Own Process' }
Assert-ServiceOwnership $service $exe
$pilotService = [pscustomobject]@{ Name=$service.Name; PathName=('"' + $exe + '" --service-lab-pilot'); StartName=$service.StartName; ServiceType=$service.ServiceType }
Assert-ServiceOwnership $pilotService $exe '--service-lab-pilot'
Expect-Refusal { Assert-ServiceOwnership $service $exe '--service-lab-pilot' } 'non reconnu'
if ((Get-InstalledServiceMode ([pscustomobject]@{ schema=1 })) -cne '--service-lab' -or
    (Get-InstalledServiceMode ([pscustomobject]@{ schema=2; service_mode='--service-lab-pilot' })) -cne '--service-lab-pilot') { throw 'Modes SCM installés incohérents.' }
Expect-Refusal { Get-InstalledServiceMode ([pscustomobject]@{ schema=2; service_mode='--service-lab' }) } 'non reconnu'
$foreign = [pscustomobject]@{ Name=$service.Name; PathName='"C:\Other\agent.exe" --service-lab'; StartName=$service.StartName; ServiceType=$service.ServiceType }
Expect-Refusal { Assert-ServiceOwnership $foreign $exe } 'non reconnu'
$manifestModel = [pscustomobject]@{ scope='LAB_ONLY'; package='client'; source_commit=('a' * 40); files=@([pscustomobject]@{ path='agent/Kermaria.Agent.exe'; sha256=('b' * 64) }) }
$stateModel = [pscustomobject]@{ role='client'; source_commit=('a' * 40); manifest_sha256=('c' * 64); files=@([pscustomobject]@{ path='agent/Kermaria.Agent.exe'; sha256=('b' * 64) }, [pscustomobject]@{ path='manifest.json'; sha256=('c' * 64) }) }
Assert-StateManifest $stateModel $manifestModel ('c' * 64) 'client'
$forgedState = [pscustomobject]@{ role='client'; source_commit=('a' * 40); manifest_sha256=('c' * 64); files=@($stateModel.files + [pscustomobject]@{ path='foreign.txt'; sha256=('d' * 64) }) }
Expect-Refusal { Assert-StateManifest $forgedState $manifestModel ('c' * 64) 'client' } 'différente'

$tempParent = [IO.Path]::GetFullPath($env:TEMP).TrimEnd('\')
$fixture = Join-Path $tempParent ('kvp-core-v01-local-test-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $fixture | Out-Null
try {
    $file = Join-Path $fixture 'composant.dll'
    [IO.File]::WriteAllText($file,'LAB_ONLY', [Text.UTF8Encoding]::new($false))
    $sha = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant()
    $state = [pscustomobject]@{ files=@([pscustomobject]@{ path='composant.dll'; sha256=$sha }) }
    [IO.File]::WriteAllText((Join-Path $fixture 'install-state.json'),'{}',[Text.UTF8Encoding]::new($false))
    Assert-InstalledFiles $fixture $state
    [IO.File]::WriteAllText($file,'ALTÉRÉ',[Text.UTF8Encoding]::new($false))
    Expect-Refusal { Assert-InstalledFiles $fixture $state } 'modifié'
    [IO.File]::WriteAllText($file,'LAB_ONLY',[Text.UTF8Encoding]::new($false))
    [IO.File]::WriteAllText((Join-Path $fixture 'etranger.txt'),'x',[Text.UTF8Encoding]::new($false))
    Expect-Refusal { Assert-InstalledFiles $fixture $state } 'étranger'
    $ownedEntries = @([pscustomobject]@{ path='composant.dll'; sha256=$sha }, [pscustomobject]@{ path='install-state.json'; sha256=(Get-FileHash -LiteralPath (Join-Path $fixture 'install-state.json') -Algorithm SHA256).Hash.ToLowerInvariant() })
    Expect-Refusal { Remove-OwnedTree $fixture $ownedEntries } 'étranger'
    if (-not (Test-Path -LiteralPath (Join-Path $fixture 'etranger.txt') -PathType Leaf) -or -not (Test-Path -LiteralPath $file -PathType Leaf)) { throw 'Rollback a supprimé un fichier étranger ou un fichier avant le refus.' }
    Remove-Item -LiteralPath (Join-Path $fixture 'etranger.txt')
    $foreignDirectory = Join-Path $fixture 'dossier-etranger'
    New-Item -ItemType Directory -Path $foreignDirectory | Out-Null
    Expect-Refusal { Remove-OwnedTree $fixture $ownedEntries } 'Dossier étranger'
    if (-not (Test-Path -LiteralPath $foreignDirectory -PathType Container)) { throw 'Rollback a supprimé un dossier étranger.' }
    Remove-Item -LiteralPath $foreignDirectory
    Remove-OwnedTree $fixture $ownedEntries
    if (Test-Path -LiteralPath $fixture) { throw 'Rollback local incomplet.' }
} finally {
    $resolved = [IO.Path]::GetFullPath($fixture)
    if (-not $resolved.StartsWith($tempParent + '\',[StringComparison]::OrdinalIgnoreCase)) { throw 'Nettoyage hors du dossier temporaire refusé.' }
    if (Test-Path -LiteralPath $resolved) { Remove-Item -LiteralPath $resolved -Recurse -Force }
}

$serviceBefore = @(Get-CimInstance Win32_Service -Filter "Name='$script:LabServiceName'" -ErrorAction Stop | Select-Object Name,PathName,State,StartMode | ConvertTo-Json -Compress) -join ''
$installRoot = Get-InstallRoot
$targetBefore = Test-Path -LiteralPath $installRoot
$install = Join-Path $PSScriptRoot 'Install-Components.ps1'
$uninstall = Join-Path $PSScriptRoot 'Uninstall-Components.ps1'
Expect-Refusal { & $install -Scope LAB_ONLY -Role client -PackageDirectory $PSScriptRoot -ExpectedManifestSha256 ('0' * 64) -ExpectedComputerName 'KVP-TEST-01' -ExpectedGuestSmbiosUuid $uuid -WhatIf } 'Hôte interdit|Identité'
Expect-Refusal { & $uninstall -Scope LAB_ONLY -Role client -ExpectedManifestSha256 ('0' * 64) -ExpectedComputerName 'KVP-TEST-01' -ExpectedGuestSmbiosUuid $uuid -WhatIf } 'Hôte interdit|Identité'
$serviceAfter = @(Get-CimInstance Win32_Service -Filter "Name='$script:LabServiceName'" -ErrorAction Stop | Select-Object Name,PathName,State,StartMode | ConvertTo-Json -Compress) -join ''
if ($serviceBefore -cne $serviceAfter -or $targetBefore -ne (Test-Path -LiteralPath $installRoot)) { throw 'WhatIf a modifié SCM ou le dossier cible.' }
Write-Host 'PASS : identité VM, runtimes, ports, ownership, refus WhatIf et absence de mutation SCM/cible. Aucun pilote ni secret.'
