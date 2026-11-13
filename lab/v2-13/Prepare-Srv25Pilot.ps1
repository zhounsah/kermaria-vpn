param(
 [Parameter(Mandatory)][guid]$ExpectedMachineUuid,
 [Parameter(Mandatory)][string]$BundleDirectory,
 [Parameter(Mandatory)][string]$ServerAddress,
 [Parameter(Mandatory)][string]$ClientAddress,
 [Parameter(Mandatory)][string]$IssuerSha256,
 [Parameter(Mandatory)][string]$MetadataSignerSha256,
 [Parameter(Mandatory)][string]$CodeSignerSha256,
 [Parameter(Mandatory)][string]$AllowedWindowsAdminGroupSid
)
$ErrorActionPreference='Stop'
if($env:COMPUTERNAME -ne 'KERMARIA-SRV-25' -or [guid](Get-CimInstance Win32_ComputerSystemProduct).UUID -ne $ExpectedMachineUuid){throw 'Cible différente'}
$stage='C:\KermariaQualification\V213-SRV25'
$root='C:\ProgramData\KermariaVPN\Candidate'
$pki="$root\Pki"
$provision="$stage\provisioning"
$common=Join-Path $BundleDirectory 'Common.ps1'
$signature=Get-AuthenticodeSignature $common
if($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Thumbprint -ne '77931DA59EA5084AA8538C084B816C2CBFEEA034'){throw 'Bibliothèque non approuvée'}
. $common
$null=Assert-CandidateMachine $ExpectedMachineUuid
$null=Assert-CandidateBundle $BundleDirectory 77931DA59EA5084AA8538C084B816C2CBFEEA034
$codeCertificate=(Get-AuthenticodeSignature (Join-Path $BundleDirectory 'api\Kermaria.ControlApi.exe')).SignerCertificate
$hash=[Security.Cryptography.SHA256]::Create()
try { $observedCodePin=[BitConverter]::ToString($hash.ComputeHash($codeCertificate.RawData)).Replace('-','') } finally { $hash.Dispose() }
if($observedCodePin -cne $CodeSignerSha256.ToUpperInvariant()){throw 'Empreinte du signataire différente du certificat du paquet'}
if(Test-Path $provision){throw 'Provisionnement déjà présent'}
New-CandidatePrivate $provision
New-CandidatePrivate "$provision\quic"
foreach($module in @(@('pki','PkiCandidate'),@('crl','CrlCandidate'))){
 $dest=Join-Path $env:ProgramFiles ('KermariaVPN\'+$module[1])
 if(Test-Path $dest){throw 'Module déjà présent'}
 New-CandidatePrivate $dest
 Get-ChildItem (Join-Path $BundleDirectory $module[0]) -Force|Copy-Item -Destination $dest -Recurse
}
$tool=Join-Path $env:ProgramFiles 'KermariaVPN\PkiCandidate\Kermaria.Pki.exe'
$crlName='KermariaVpnCrlCandidate'
if(Get-Service $crlName -ErrorAction SilentlyContinue){throw 'Service CRL préexistant'}
$url='http://'+$ServerAddress+':18080'
$route='/crl/srv25-ca.crl'
$crlArgs=@('--urls',$url,'--Crl:ServiceName',$crlName,'--Crl:Path',"$pki\public\srv25-ca.crl",'--Crl:IssuerCertificatePath',"$pki\public\srv25-ca.der",'--Crl:IssuerSha256',$IssuerSha256,'--Crl:CheckpointPath',"$pki\publication-state\crl-checkpoint.json",'--Crl:Route',$route,'--Crl:RenewEnabled','true','--Crl:RenewExecutable',$tool,'--Crl:RenewStatePath',"$pki\state\ca-registry.json",'--Crl:RenewWarningHours','1','--Crl:PollSeconds','300')
$crlImage='"'+(Join-Path $env:ProgramFiles 'KermariaVPN\CrlCandidate\CrlService.exe')+'" '+(($crlArgs|ForEach-Object {'"'+$_+'"'}) -join ' ')
New-Service -Name $crlName -DisplayName 'Kermaria VPN publication CRL pilote SRV25' -BinaryPathName $crlImage -StartupType Automatic|Out-Null
Start-Service $crlName
& $tool bootstrap-accept --key-name Kermaria-SRV25-V213-QUIC --certificate "$pki\public\server.cert.pem" --issuer "$pki\public\srv25-ca.der" --issuer-sha256 $IssuerSha256 --crl-url ($url+$route) --crl-state "$pki\state\server-accept-crl.json" --kind server-quic-export|Out-Null
if($LASTEXITCODE -ne 0){throw 'Association TLS serveur refusée'}
Import-Certificate -FilePath "$pki\public\srv25-ca.der" -CertStoreLocation Cert:\LocalMachine\Root|Out-Null
$pem=Get-Content "$pki\public\server.cert.pem" -Raw
$der=[Convert]::FromBase64String(($pem -replace '-----BEGIN CERTIFICATE-----','' -replace '-----END CERTIFICATE-----','' -replace '\s',''))
[IO.File]::WriteAllBytes("$pki\public\server.der",$der)
$serverPin=(Get-FileHash "$pki\public\server.der").Hash.ToLowerInvariant()
$signer="$stage\metadata\metadata-signer\Kermaria.UpdateSigner.exe"
$env:KVPN_CANDIDATE_UPDATE_SIGNER='PREPRODUCTION_CANDIDATE'
$env:KVPN_LAB_UPDATE_SIGNER=$null
$env:KVPN_CANDIDATE_SIGNER_AUDIT="$pki\state\metadata-signing-audit.jsonl"
& $signer public $MetadataSignerSha256 "$pki\public\metadata-public.json"|Out-Null
if($LASTEXITCODE -ne 0){throw 'Clé publique de métadonnées indisponible'}
$spki=(Get-Content "$pki\public\metadata-public.json" -Raw|ConvertFrom-Json).spki
function Token { $bytes=New-Object byte[] 32; $rng=[Security.Cryptography.RandomNumberGenerator]::Create();try{$rng.GetBytes($bytes);[Convert]::ToBase64String($bytes)}finally{$rng.Dispose()} }
function Json($value,$path){if(Test-Path $path){throw 'Configuration déjà présente'};[IO.File]::WriteAllText($path,($value|ConvertTo-Json -Depth 10),[Text.UTF8Encoding]::new($false))}
New-CandidatePrivate "$root\MachineCrl"
Json ([ordered]@{schema='kermaria-control-service-v1';mode='PREPRODUCTION_CANDIDATE';organization='srv25-pilot';port=5090;adminToken=(Token);auditorToken=(Token);webOrigin='http://127.0.0.1:5090';enginePort=$null;engineToken='';controlToken='';enableUpdateStore=$true;machine=[ordered]@{mode='PREPRODUCTION_CANDIDATE';addresses=$ServerAddress;port=5443;serverCertificateSha256=$serverPin;rootCertificateSha256=$IssuerSha256.ToLowerInvariant();freshCrlUrl=($url+$route);freshCrlStateDirectory="$root\MachineCrl"};updateEnrollmentRootSha256=$IssuerSha256.ToLowerInvariant();updateRoot="$root\Updates";allowedWindowsAdminGroupSid=$AllowedWindowsAdminGroupSid}) "$provision\api-service.json"
Json ([ordered]@{schema='kermaria-update-store-v1';mode='PREPRODUCTION_CANDIDATE';organization='srv25-pilot';catalogPublicKey=$spki;packagePublicKey=$spki;authenticodeSignerSha256=$CodeSignerSha256.ToLowerInvariant();orderSignerCertificateSha256=$MetadataSignerSha256.ToLowerInvariant();enableRenewal=$true}) "$provision\update-config.json"
Json ([ordered]@{listenUrl=$url;route=$route;path="$pki\public\srv25-ca.crl";issuerCertificatePath="$pki\public\srv25-ca.der";issuerSha256=$IssuerSha256;checkpointPath="$pki\publication-state\crl-checkpoint.json";renewEnabled=$true;renewStatePath="$pki\state\ca-registry.json";renewWarningHours=1;pollSeconds=300}) "$provision\crl-service.json"
Copy-Item -LiteralPath "$pki\public\server.der","$pki\secret\server-key.der" -Destination "$provision\quic"
Copy-Item -LiteralPath "$pki\public\srv25-ca.der" -Destination "$provision\quic\client-ca.der"
Copy-Item -LiteralPath "$pki\public\srv25-ca.crl" -Destination "$provision\quic\client.crl"
foreach($name in @('policy.json','policy.sig','policy-public.bin','policy-state','journal-key.bin')){Copy-Item -LiteralPath "$stage\vpn-policy\$name" -Destination "$provision\quic\$name"}
$policyPin=(Get-FileHash "$provision\quic\policy-public.bin").Hash
Json ([ordered]@{schema='kermaria-quic-l3-active-v1';mode='ACTIVE_CANDIDATE';binarySha256=(Get-FileHash (Join-Path $BundleDirectory 'quic\kvp-server-active.exe')).Hash;organization='srv25-pilot';listeners=@($ServerAddress+':4433');allowedPeers=@($ClientAddress);shutdownSeconds=20;crlPath="$pki\public\srv25-ca.crl";crlHealthUrl=($url+$route)}) "$provision\quic\service.json"
Json ([ordered]@{schema='kermaria-candidate-deployment-v1';scope='PREPRODUCTION_CANDIDATE';role='server';machineUuid=$ExpectedMachineUuid.ToString('D');organization='srv25-pilot';policyPublicKeySha256=$policyPin}) "$provision\deployment.json"
[pscustomobject]@{utc=[DateTimeOffset]::UtcNow.ToString('o');serverCertificateSha256=$serverPin;policyPublicKeySha256=$policyPin;clientAddress=$ClientAddress;configurationWritten=$true;secretsPrinted=$false;crlService=(Get-Service $crlName).Status.ToString()}
