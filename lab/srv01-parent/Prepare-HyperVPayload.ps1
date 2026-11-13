param(
    [Parameter(Mandatory)][guid]$MachineId,
    [Parameter(Mandatory)][ValidateSet('LAB_ONLY')][string]$ConfirmLab,
    [Parameter(Mandatory)][string]$PrivateSourcePayload
)
$ErrorActionPreference='Stop'
if($MachineId -eq [guid]::Empty){throw 'UUID invite absent'}
$repo=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
$runtime=Join-Path $env:LOCALAPPDATA 'KermariaVPN\BuildRuns\client-protocols-20261110\lab-runtime'
$sourcePayload=[IO.Path]::GetFullPath($PrivateSourcePayload)
foreach($required in @('lab-config.json','wireguard.dll','client.pfx','client-pfx-password.secret','ca.crt','ppp-password.secret','wg-client.key')){if(!(Test-Path -LiteralPath (Join-Path $sourcePayload $required) -PathType Leaf)){throw "Artefact prive absent : $required"}}
$out=Join-Path $runtime 'hyperv-speed8'
$payload=Join-Path $out 'payload'
New-Item -ItemType Directory -Path $payload -Force|Out-Null
$acl=[Security.AccessControl.DirectorySecurity]::new()
$acl.SetAccessRuleProtection($true,$false)
$user=[Security.Principal.WindowsIdentity]::GetCurrent().User
$acl.SetOwner($user)
foreach($sid in @($user.Value,'S-1-5-18','S-1-5-32-544')){$acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new($sid),'FullControl','ContainerInherit,ObjectInherit','None','Allow'))}
$existingAcl=Get-Acl -LiteralPath $out
$allowedOwners=@($user.Value,'S-1-5-18','S-1-5-32-544')
$outsideAllow=@($existingAcl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])|Where-Object {$_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Value -notin $allowedOwners})
if(!$existingAcl.AreAccessRulesProtected -or $existingAcl.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne $user.Value -or $outsideAllow.Count -ne 0){Set-Acl -LiteralPath $out -AclObject $acl}
& dotnet publish (Join-Path $repo 'windows\client\Kermaria.NativeLab\Kermaria.NativeLab.csproj') -c Release -r win-x64 --self-contained true -o $payload --nologo -v minimal
if($LASTEXITCODE -ne 0){throw 'Publication echouee'}
foreach($name in @('wireguard.dll','client.pfx','client-pfx-password.secret','ca.crt','ppp-password.secret','wg-client.key')){
    $source=Join-Path $sourcePayload $name
    if(Test-Path -LiteralPath $source){Copy-Item -LiteralPath $source -Destination (Join-Path $payload $name) -Force}
}
$sourceConfig=Get-Content -LiteralPath (Join-Path $sourcePayload 'lab-config.json') -Raw|ConvertFrom-Json
$cfg=[ordered]@{machineId=$MachineId.ToString();serverName=$sourceConfig.serverName;serverAddress=$sourceConfig.serverAddress;wireguardPublicKey=$sourceConfig.wireguardPublicKey;wireguardLibrarySha256=$sourceConfig.wireguardLibrarySha256;serverCertificateThumbprint=$sourceConfig.serverCertificateThumbprint;protocols=@('wireguard','ikev2','l2tp_ipsec');speedTest=[ordered]@{seconds=15;repetitions=3;warmupSeconds=2};labHypervisor='Hyper-V';machineName='KVP-SPEED8-CLI';clientTransportMac='00155D77AA10'}
$cfg|ConvertTo-Json -Depth 8|Set-Content -LiteralPath (Join-Path $payload 'lab-config.json') -Encoding utf8
Copy-Item -LiteralPath (Join-Path $repo 'lab\native-protocols\Prepare-GuestNative.ps1') -Destination $payload -Force
Copy-Item -LiteralPath (Join-Path $repo 'windows\client\Kermaria.NativeVpn\Ras\Provisionner-Pbk-Lab.ps1') -Destination $payload -Force
[IO.File]::WriteAllText((Join-Path $payload 'KVPN-NATIVE-TEST.txt'),'LAB_ONLY_SIGNED_NATIVE_TEST_PAYLOAD')
$files=@(Get-ChildItem -LiteralPath $payload -File|Where-Object Name -NotIn @('payload-manifest.json','payload-manifest.sig')|Sort-Object Name|ForEach-Object{
    if($_.Name -cnotmatch '^[A-Za-z0-9_.-]{1,180}$' -or $_.Length -gt 67108864){throw 'Fichier invalide'}
    [ordered]@{name=$_.Name;sha256=(Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash}
})
$bytes=[Text.UTF8Encoding]::new($false).GetBytes(([ordered]@{mode='LAB_ONLY';machineId=$MachineId.ToString();files=$files}|ConvertTo-Json -Depth 5 -Compress))
[IO.File]::WriteAllBytes((Join-Path $payload 'payload-manifest.json'),$bytes)
$signer=[Security.Cryptography.RSA]::Create()
try{$signer.FromXmlString([IO.File]::ReadAllText((Join-Path $runtime 'payload-signer-private.xml')));[IO.File]::WriteAllText((Join-Path $payload 'payload-manifest.sig'),[Convert]::ToBase64String($signer.SignData($bytes,[Security.Cryptography.HashAlgorithmName]::SHA256,[Security.Cryptography.RSASignaturePadding]::Pkcs1)))}finally{$signer.Dispose()}
$bootstrap=[IO.File]::ReadAllText((Join-Path $repo 'lab\native-protocols\windows_bootstrap.ps1')).Replace('__MACHINE_NAME__','KVP-SPEED8-CLI').Replace('__MACHINE_ID__',$MachineId.ToString()).Replace('__PUBLIC_XML__',[IO.File]::ReadAllText((Join-Path $runtime 'payload-signer-public.xml')))
[IO.File]::WriteAllText((Join-Path $out 'bootstrap.ps1'),$bootstrap)
Write-Output "LAB_ONLY payload Hyper-V prepare : $($files.Count) fichiers signes ; secrets non affiches"
