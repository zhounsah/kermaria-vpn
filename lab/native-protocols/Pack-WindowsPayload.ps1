param(
    [Parameter(Mandatory)][string]$RuntimeDirectory,
    [Parameter(Mandatory)][ValidatePattern('^native-test-[0-9]{2}\.iso$')][string]$ImageName,
    [Parameter(Mandatory)][ValidateSet('LAB_ONLY')][string]$ConfirmLab
)
$ErrorActionPreference='Stop'
$runtime=[IO.Path]::GetFullPath($RuntimeDirectory)
$payload=Join-Path $runtime 'payload'
if(!(Test-Path (Join-Path $runtime 'windows-machine-id.txt')) -or !(Test-Path (Join-Path $runtime 'payload-signer-private.xml'))){throw 'Campagne privée non préparée'}
$repository=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
& dotnet publish (Join-Path $repository 'windows\client\Kermaria.NativeLab\Kermaria.NativeLab.csproj') -c Release -r win-x64 --self-contained true -o $payload --nologo -v minimal
if($LASTEXITCODE -ne 0){throw 'Publication du banc échouée'}
Copy-Item -LiteralPath (Join-Path $repository 'windows\client\Kermaria.NativeVpn\Ras\Provisionner-Pbk-Lab.ps1') -Destination (Join-Path $payload 'Provisionner-Pbk-Lab.ps1') -Force
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'Prepare-GuestNative.ps1') -Destination (Join-Path $payload 'Prepare-GuestNative.ps1') -Force
[IO.File]::WriteAllText((Join-Path $payload 'KVPN-NATIVE-TEST.txt'),'LAB_ONLY_SIGNED_NATIVE_TEST_PAYLOAD')
$files=@(Get-ChildItem -LiteralPath $payload -File | Where-Object Name -NotIn @('payload-manifest.json','payload-manifest.sig') | Sort-Object Name | ForEach-Object {
    if($_.Name -cnotmatch '^[A-Za-z0-9_.-]{1,180}$' -or $_.Length -gt 67108864){throw 'Fichier du banc invalide'}
    [ordered]@{name=$_.Name;sha256=(Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash}
})
if($files.Count -gt 1000){throw 'Banc trop volumineux'}
$manifest=[ordered]@{mode='LAB_ONLY';machineId=[IO.File]::ReadAllText((Join-Path $runtime 'windows-machine-id.txt')).Trim();files=$files}
$bytes=[Text.UTF8Encoding]::new($false).GetBytes(($manifest | ConvertTo-Json -Depth 5 -Compress))
[IO.File]::WriteAllBytes((Join-Path $payload 'payload-manifest.json'),$bytes)
$signer=[Security.Cryptography.RSA]::Create()
try {
    $signer.FromXmlString([IO.File]::ReadAllText((Join-Path $runtime 'payload-signer-private.xml')))
    $signature=$signer.SignData($bytes,[Security.Cryptography.HashAlgorithmName]::SHA256,[Security.Cryptography.RSASignaturePadding]::Pkcs1)
    [IO.File]::WriteAllText((Join-Path $payload 'payload-manifest.sig'),[Convert]::ToBase64String($signature))
}finally{$signer.Dispose()}
$linuxRuntime='/mnt/'+$runtime.Substring(0,1).ToLowerInvariant()+$runtime.Substring(2).Replace('\','/')
& wsl.exe -d Ubuntu-26.04 -- /var/tmp/kvp-native-protocols-20261110/tools/genisoimage -quiet -J -R -V KVPN_NATIVE_TEST -o "$linuxRuntime/$ImageName" "$linuxRuntime/payload"
if($LASTEXITCODE -ne 0){throw 'Image de test non créée'}
Write-Output "LAB_ONLY image signée : $ImageName ; $($files.Count) fichiers ; aucun secret affiché"
