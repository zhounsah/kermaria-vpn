param([Parameter(Mandatory)][string]$OutputDirectory,[Parameter(Mandatory)][string]$CertificatePath,[Parameter(Mandatory)][string]$WireGuardSdkDirectory)
$ErrorActionPreference='Stop'
$root=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
$output=[IO.Path]::GetFullPath($OutputDirectory)
if(Test-Path -LiteralPath $output){throw 'Sortie neuve requise'}
New-Item -ItemType Directory -Path $output|Out-Null
$acl=[Security.AccessControl.DirectorySecurity]::new();$acl.SetAccessRuleProtection($true,$false);$user=[Security.Principal.WindowsIdentity]::GetCurrent().User;$acl.SetOwner($user)
foreach($sid in @($user.Value,'S-1-5-18','S-1-5-32-544')){$acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new($sid),'FullControl','ContainerInherit,ObjectInherit','None','Allow'))}
Set-Acl -LiteralPath $output -AclObject $acl
foreach($pair in @(@('server\control-api\Kermaria.ControlApi\Kermaria.ControlApi.csproj','api'),@('windows\server\Kermaria.NativeGateway.Host\Kermaria.NativeGateway.Host.csproj','host'),@('windows\server\Kermaria.NativeGateway.Transport\Probe\Transport.NativeProbe.csproj','host\probe'))){
    & dotnet publish (Join-Path $root $pair[0]) -c Release -r win-x64 --self-contained true -p:Version=0.7.1 -p:FileVersion=1.0.7.1 -p:AssemblyVersion=1.0.0.0 -o (Join-Path $output $pair[1]) --nologo -v quiet
    if($LASTEXITCODE -ne 0){throw "Publication $($pair[1]) echouee"}
}
$dll=Join-Path $WireGuardSdkDirectory 'bin\amd64\wireguard.dll'
if((Get-FileHash -LiteralPath $dll).Hash -cne 'B1B85E072C45D81358BE29D94C599DC76652F912BE8C0F0A41E2D5D89A6461D3' -or (Get-AuthenticodeSignature -LiteralPath $dll).Status -ne 'Valid'){throw 'SDK WireGuard non approuve'}
Copy-Item -LiteralPath $dll -Destination (Join-Path $output 'host\wireguard.dll')
Copy-Item -LiteralPath (Join-Path $WireGuardSdkDirectory 'LICENSE.txt') -Destination (Join-Path $output 'host\WireGuardNT-LICENSE.txt')
Copy-Item -LiteralPath (Join-Path $root 'windows\server\Kermaria.NativeGateway.Transport\Apply-RrasRole.ps1') -Destination (Join-Path $output 'host\Apply-RrasRole.ps1')
$owned=@(Get-ChildItem -LiteralPath $output -Recurse -File|Where-Object {$_.FullName -notmatch '[\\/]Tests[\\/]' -and ($_.Name -match '^Kermaria\..*\.(exe|dll)$' -or $_.Name -in @('Transport.NativeProbe.exe','Transport.NativeProbe.dll','Apply-RrasRole.ps1'))}|ForEach-Object FullName)
& (Join-Path $root 'server\control-api\prod-standby-package\Sign-Artifacts.ps1') -CertificatePath $CertificatePath -ArtifactPath $owned|Out-Null
if($LASTEXITCODE -ne 0){throw 'Signature des modules serveur echouee'}
$entries=@(Get-ChildItem -LiteralPath $output -Recurse -File|Where-Object {$relative=[IO.Path]::GetRelativePath($output,$_.FullName).Replace('\','/');$relative -notmatch '^api/wwwroot|(^|/)(Tests|bin|obj)/' -and $_.Extension -ne '.pdb'}|Sort-Object FullName)
$manifest=[ordered]@{mode='PREPRODUCTION_CANDIDATE';version='0.7.1';sourceCommit=(& git -C $root rev-parse HEAD);files=@($entries|ForEach-Object {[ordered]@{path=[IO.Path]::GetRelativePath($output,$_.FullName).Replace('\','/');sha256=(Get-FileHash -LiteralPath $_.FullName).Hash;length=$_.Length}})}
$manifest|ConvertTo-Json -Depth 6|Set-Content -LiteralPath (Join-Path $output 'manifest.json') -Encoding utf8
$zip=Join-Path $output 'Kermaria-Native-Server-0.7.1.zip'
$archive=[IO.Compression.ZipFile]::Open($zip,[IO.Compression.ZipArchiveMode]::Create)
try{foreach($file in $entries){[IO.Compression.ZipFileExtensions]::CreateEntryFromFile($archive,$file.FullName,[IO.Path]::GetRelativePath($output,$file.FullName).Replace('\','/'),[IO.Compression.CompressionLevel]::Fastest)|Out-Null};[IO.Compression.ZipFileExtensions]::CreateEntryFromFile($archive,(Join-Path $output 'manifest.json'),'manifest.json')|Out-Null}finally{$archive.Dispose()}
[pscustomobject]@{archive=$zip;sha256=(Get-FileHash -LiteralPath $zip).Hash;files=$entries.Count;consoleAssets='preserved_on_server'}|ConvertTo-Json
