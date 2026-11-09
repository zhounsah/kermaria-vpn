param([string]$NativeMsiPath)
$ErrorActionPreference='Stop'
Set-StrictMode -Version 2
$script=Join-Path (Split-Path $PSScriptRoot) 'Install-BetaClient.ps1'
$tokens=$null; $errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($script,[ref]$tokens,[ref]$errors)
if($errors.Count){throw "Analyse PS5.1 : $($errors[0].Message)"}
foreach($name in @('Get-BetaSha256','Assert-BetaFields','Assert-BetaSecureBoot','Assert-BetaClientManifest','Assert-BetaProvisioning','Assert-BetaP256Spki','Assert-BetaConfigurations','Assert-BetaNewState','Get-BetaClientUri','Assert-BetaSignature','Assert-BetaGatewayPayload','Get-BetaMsiProperty','Get-BetaMsiFileNames','Test-BetaBytesEqual','Get-BetaRootAlreadyTrusted','Set-BetaPublicRoot')) {
    $def=$ast.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $name},$true)
    if(-not $def){throw "Fonction absente : $name"}; Invoke-Expression $def.Extent.Text
}
$script:count=0
function Check([bool]$Condition,[string]$Name) { $script:count++; if(-not $Condition){throw "Echec : $Name"} }
function Reject([scriptblock]$Action,[string]$Name) { $fail=$false; try{& $Action}catch{$fail=$true}; Check $fail $Name }
$script:signatureStatus='Valid'; $script:signatureThumb='A'*40
function Get-AuthenticodeSignature { param($LiteralPath) [pscustomobject]@{Status=$script:signatureStatus;SignerCertificate=[pscustomobject]@{Thumbprint=$script:signatureThumb}} }
Assert-BetaSignature 'fixture.exe' ('A'*40); Check $true 'signataire approuvé'
Reject {Assert-BetaSignature 'fixture.exe' ('B'*40)} 'signataire différent'
$script:signatureStatus='NotSigned'; Reject {Assert-BetaSignature 'fixture.exe' ('A'*40)} 'signature absente'
$uuid=[guid]'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'; $root='A'*64; $client='B'*64
$hex='3059301306072A8648CE3D020106082A8648CE3D030107034200046B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C2964FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5'
$spkiBytes=[byte[]]@(for($i=0;$i -lt $hex.Length;$i+=2){[Convert]::ToByte($hex.Substring($i,2),16)})
$spki=[Convert]::ToBase64String($spkiBytes); $spkiBytes[40]=$spkiBytes[40] -bxor 1; $otherSpki=[Convert]::ToBase64String($spkiBytes)
Assert-BetaP256Spki $spki; Check $true 'forme SPKI P-256'
Reject {Assert-BetaP256Spki 'AQ=='} 'SPKI tronqué'
Reject {Assert-BetaP256Spki ($spki+'=')} 'base64 SPKI non canonique'
$names=@('root.der','client.cer','profiles.json','update-config.json','update-pipeline.json','renewal-config.v1.json','vpn-trust.json','updater-trust.json')
function New-Provision {
    [pscustomobject]@{schema='kermaria-beta-client-provisioning-v1';scope='PREPRODUCTION_CANDIDATE';machineUuid=$uuid.ToString('D');cngKeyName='client-key';rootSha256=$root;clientSha256=$client;crlUrl='http://crl.invalid/test.crl';msiSha256=('C'*64);productCode='{DDDDDDDD-DDDD-4DDD-8DDD-DDDDDDDDDDDD}';productVersion='0.4.0';files=@($names | ForEach-Object {[pscustomobject]@{path=$_;sha256=('D'*64)}})}
}
$m=New-Provision; Check ((Assert-BetaProvisioning $m $uuid $root).Count -eq 8) 'provision valide'
$script:secureBootResult=$true; $script:secureBootThrows=$false
function Confirm-SecureBootUEFI { param($ErrorAction) if($script:secureBootThrows) { throw 'Accès refusé ou état indisponible' }; return $script:secureBootResult }
$rdc=[guid]'34410903-c889-9440-ac10-cd1f0112fe1e'
$m=New-Provision; Assert-BetaSecureBoot $m $uuid; Check $true 'Secure Boot actif par défaut'
$script:secureBootResult=$false; Reject {Assert-BetaSecureBoot $m $uuid} 'Secure Boot désactivé refusé par défaut'
$m | Add-Member -NotePropertyName secureBootPolicy -NotePropertyValue 'REQUIRE_ENABLED'; Reject {Assert-BetaSecureBoot $m $uuid} 'politique explicite exige Secure Boot'
$m.secureBootPolicy='ALLOW_EXISTING_DISABLED'; $m.machineUuid=$rdc.ToString('D'); Check ((Assert-BetaProvisioning $m $rdc $root).Count -eq 8) 'provision avec exception'
Assert-BetaSecureBoot $m $rdc; Check $true 'exception RDC-07 et false explicite'
Reject {Assert-BetaSecureBoot $m $uuid} 'exception refusée pour autre UUID'
Reject {Assert-BetaProvisioning $m $uuid $root} 'UUID du provisioning lié à la machine'
$script:secureBootResult=$true; Assert-BetaSecureBoot $m $rdc; Check $true 'exception accepte aussi Secure Boot actif'
$script:secureBootThrows=$true; Reject {Assert-BetaSecureBoot $m $rdc} 'erreur Secure Boot refusée'; $script:secureBootThrows=$false
$script:secureBootResult=$null; Reject {Assert-BetaSecureBoot $m $rdc} 'état Secure Boot absent refusé'
$script:secureBootResult='False'; Reject {Assert-BetaSecureBoot $m $rdc} 'état Secure Boot non booléen refusé'
foreach($invalid in @('allow_existing_disabled','', 'UNKNOWN', $null)) { $m.secureBootPolicy=$invalid; Reject {Assert-BetaSecureBoot $m $rdc} 'politique invalide refusée' }
$m=New-Provision; $m.machineUuid='bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb'; Reject {Assert-BetaProvisioning $m $uuid $root} 'UUID incorrect'
$m=New-Provision; $m.rootSha256='E'*64; Reject {Assert-BetaProvisioning $m $uuid $root} 'pin différent'
$m=New-Provision; $m.cngKeyName='../other'; Reject {Assert-BetaProvisioning $m $uuid $root} 'nom de clé'
$m=New-Provision; $m.files[0].path='../root.der'; Reject {Assert-BetaProvisioning $m $uuid $root} 'chemin'
$m=New-Provision; $m.files[0].path='client.cer'; Reject {Assert-BetaProvisioning $m $uuid $root} 'doublon fichier'
$m=New-Provision; $m.files[0].sha256='x'; Reject {Assert-BetaProvisioning $m $uuid $root} 'hash invalide'
$m=New-Provision; $m.productVersion='0.3.0'; Reject {Assert-BetaProvisioning $m $uuid $root} 'version'
$m=New-Provision; $m.productVersion='0.4.1'; Check ((Assert-BetaProvisioning $m $uuid $root).Count -eq 8) 'manifeste 0.4.1'
$m=New-Provision; $m.productVersion='0.4.3'; Reject {Assert-BetaProvisioning $m $uuid $root} 'version future non approuvée'
$m=New-Provision; $m.productVersion='0.5.0'; Check ((Assert-BetaProvisioning $m $uuid $root).Count -eq 8) 'manifeste 0.5.0'
Assert-BetaGatewayPayload '0.5.0' @('Kermaria.Agent.dll','Kermaria.NetworkAccess.dll'); Check $true 'dépendance Gateway 0.5.0'
Reject {Assert-BetaGatewayPayload '0.5.0' @('Kermaria.Agent.dll')} 'dépendance Gateway 0.5.0 manquante'
Assert-BetaGatewayPayload '0.4.0' @('Kermaria.Agent.dll'); Check $true 'base sans dépendance Gateway'
Assert-BetaGatewayPayload '0.4.1' @('Kermaria.Agent.dll','Kermaria.NetworkAccess.dll','Autre.dll'); Check $true 'dépendance Gateway et fichiers supplémentaires'
Assert-BetaGatewayPayload '0.4.1' @('ABC123~1.DLL|Kermaria.NetworkAccess.dll'); Check $true 'nom MSI court et long'
Reject {Assert-BetaGatewayPayload '0.4.1' @('Kermaria.Agent.dll','Kermaria.NetworkAccess.old.dll')} 'dépendance Gateway manquante'
$m=New-Provision; $m.crlUrl='https://crl.invalid/a'; Reject {Assert-BetaProvisioning $m $uuid $root} 'URL CRL'
$m=New-Provision; $m | Add-Member -NotePropertyName privateKey -NotePropertyValue 'x'; Reject {Assert-BetaProvisioning $m $uuid $root} 'champ inattendu'
$uri='urn:kermaria:update:PREPRODUCTION_CANDIDATE:org:client1'; $uriBytes=[Text.Encoding]::ASCII.GetBytes($uri)
$san=[pscustomobject]@{Extensions=@([pscustomobject]@{Oid=[pscustomobject]@{Value='2.5.29.17'};RawData=[byte[]](@(0x30,($uriBytes.Length+2),0x86,$uriBytes.Length)+$uriBytes)})}
Check ((Get-BetaClientUri $san) -ceq $uri) 'SAN URI'
$san.Extensions[0].RawData[2]=0x82; Reject {Get-BetaClientUri $san} 'SAN sans URI'
function New-Configs {
    $p=[pscustomobject]@{Id='client1';DisplayName='Client';LocalMac='020000000001';PeerMac='020000000002';LocalIp='10.8.0.1';PeerIp='10.8.0.2';Port=1;Vlan=1;Revision=1;AdapterName='KVPN';TransportLocalIp='192.0.2.1';TransportRemoteIp='192.0.2.2';TransportRemotePort=443;ServerName='vpn.invalid';Organization='org';Hub='hub';RootSha256=$root;ClientSha256=$client;DeploymentScope='PREPRODUCTION_CANDIDATE'}
    $profiles=[pscustomobject]@{Mode='ACTIVE_CANDIDATE';Profiles=@($p)}
    $update=[pscustomobject]@{schema='kermaria-update-config-v1';clientId='client1';origin='https://update.invalid/';endpoint='https://update.invalid/poll';clientCertificateSha256=$client;codeSignerCertificateSha256=('C'*64);metadataPublicKey=$spki;packagePublicKey=$spki;pollIntervalSeconds=60;deploymentScope='PREPRODUCTION_CANDIDATE'}
    $pipeline=[pscustomobject]@{schema='kermaria-update-pipeline-v1';mode='ACTIVE_CANDIDATE';organization='org';catalogPublicKey=$spki}
    $renewal=[pscustomobject]@{schema='kermaria-update-renewal-v1';mode='PREPRODUCTION_CANDIDATE';organization='org'}
    $vpn=[pscustomobject]@{schema='kermaria-candidate-trust-v1';scope='PREPRODUCTION_CANDIDATE';issuerSha256=$root;crlUrl='http://crl.invalid/test.crl';checkpointDirectory='C:\vpn'}
    $up=[pscustomobject]@{schema='kermaria-candidate-trust-v1';scope='PREPRODUCTION_CANDIDATE';issuerSha256=$root;crlUrl='http://crl.invalid/test.crl';checkpointDirectory='C:\up'}
    return @($profiles,$update,$pipeline,$renewal,$vpn,$up)
}
function Validate($c,[string]$version='0.4.0') { $m=New-Provision; $m.productVersion=$version; Assert-BetaConfigurations $c[0] $c[1] $c[2] $c[3] $c[4] $c[5] $m 'C:\vpn' 'C:\up' }
$c=New-Configs; Validate $c; Check $true 'configurations liées'
$c=New-Configs; $c[0].Mode='LAB_ONLY'; Reject {Validate $c} 'mode profil'
$c=New-Configs; $c[0].Profiles[0].LocalIp='10.8.0.3'; Reject {Validate $c} 'adresse /30'
$c=New-Configs; $c[0].Profiles[0].ClientSha256='C'*64; Reject {Validate $c} 'certificat profil'
$c=New-Configs; $c[1].endpoint='https://other.invalid/poll'; Reject {Validate $c} 'origine updater'
$c=New-Configs; $c[2].organization='autre'; Reject {Validate $c} 'organisation pipeline'
$c=New-Configs; $c[3].mode='LAB_ONLY'; Reject {Validate $c} 'renouvellement'
$c=New-Configs; $c[4].checkpointDirectory='C:\up'; Reject {Validate $c} 'checkpoint VPN'
$c=New-Configs; $c[5].issuerSha256='D'*64; Reject {Validate $c} 'CA updater'
$c=New-Configs; $c[0].Profiles=@(); Reject {Validate $c} 'profil absent'
$c=New-Configs; $c[2].catalogPublicKey='????'; Reject {Validate $c} 'base64'
function Gateway-Config([string]$url='https://update.invalid/machine/v1/network-access/grant?clientId=client1&gateway=0') {
    $c=New-Configs; $c[0].Profiles[0] | Add-Member -NotePropertyName NetworkAccessEndpoint -NotePropertyValue $url; return $c
}
$c=New-Configs; Validate $c '0.4.1'; Check $true '0.4.1 sans Gateway'
$c=New-Configs; $c[0].Profiles[0] | Add-Member -NotePropertyName NetworkAccessEndpoint -NotePropertyValue $null; Validate $c '0.4.1'; Check $true 'Gateway null en 0.4.1'
$c=Gateway-Config; Validate $c '0.4.1'; Check $true 'endpoint Gateway valide'
$c=Gateway-Config; $c[0].Profiles[0]|Add-Member -NotePropertyName DnsServers -NotePropertyValue @('192.168.50.53'); Validate $c '0.4.2'; Check $true 'DNS explicites 0.4.2'
Reject {Validate $c '0.4.1'} 'DNS incompatibles 0.4.1'
$c=New-Configs; $c[0].Profiles[0]|Add-Member -NotePropertyName DnsServers -NotePropertyValue @('192.168.50.53'); Reject {Validate $c '0.4.2'} 'DNS sans grant'
$c=Gateway-Config; $c[0].Profiles[0]|Add-Member -NotePropertyName DnsServers -NotePropertyValue @('192.168.50.53','192.168.50.53'); Reject {Validate $c '0.4.2'} 'DNS dupliqués'
$c=Gateway-Config; Reject {Validate $c} 'Gateway incompatible 0.4.0'
$c=New-Configs; $c[0].Profiles[0] | Add-Member -NotePropertyName NetworkAccessEndpoint -NotePropertyValue $null; Reject {Validate $c} 'propriété null incompatible 0.4.0'
$c=Gateway-Config 'http://update.invalid/machine/v1/network-access/grant?clientId=client1&gateway=0'; Reject {Validate $c '0.4.1'} 'Gateway HTTP'
$c=Gateway-Config 'https://other.invalid/machine/v1/network-access/grant?clientId=client1&gateway=0'; Reject {Validate $c '0.4.1'} 'origine Gateway différente'
$c=Gateway-Config 'https://update.invalid:444/machine/v1/network-access/grant?clientId=client1&gateway=0'; Reject {Validate $c '0.4.1'} 'port Gateway différent'
$c=Gateway-Config 'https://user@update.invalid/machine/v1/network-access/grant?clientId=client1&gateway=0'; Reject {Validate $c '0.4.1'} 'userinfo Gateway'
$c=Gateway-Config 'https://update.invalid/machine/v1/network-access/grant?clientId=client1&gateway=0#x'; Reject {Validate $c '0.4.1'} 'fragment Gateway'
$c=Gateway-Config 'https://update.invalid/machine/v1/network-access/other?clientId=client1&gateway=0'; Reject {Validate $c '0.4.1'} 'chemin Gateway'
$c=Gateway-Config 'https://update.invalid/machine/v1/network-access/grant?clientId=other&gateway=0'; Reject {Validate $c '0.4.1'} 'client Gateway'
$c=Gateway-Config 'https://update.invalid/machine/v1/network-access/grant?clientId=client1&gateway=1'; Reject {Validate $c '0.4.1'} 'rôle Gateway'
$c=Gateway-Config 'https://update.invalid/machine/v1/network-access/grant?clientId=client1&gateway=0&extra=1'; Reject {Validate $c '0.4.1'} 'paramètre supplémentaire'
$c=Gateway-Config ''; Reject {Validate $c '0.4.1'} 'endpoint vide'
$c=Gateway-Config; $c[2].catalogPublicKey=$otherSpki; Reject {Validate $c '0.4.1'} 'continuité SPKI catalogue'
$c=Gateway-Config; $c[4].issuerSha256='D'*64; Reject {Validate $c '0.4.1'} 'CA VPN Gateway'
$c=Gateway-Config; $c[5].issuerSha256='D'*64; Reject {Validate $c '0.4.1'} 'CA updater Gateway'
$c=Gateway-Config; $c[0].Profiles[0] | Add-Member -NotePropertyName AllowedPrefixes -NotePropertyValue @('10.2.0.0/16'); Reject {Validate $c '0.4.1'} 'préfixe non contractuel dans profil'
$script:pathCollision=$false; $script:serviceCollision=$false
function Test-Path {param($LiteralPath) return $script:pathCollision}
function Get-Service {param($Name,$ErrorAction) if($script:serviceCollision){return [pscustomobject]@{Name=$Name}}}
$empty=[pscustomobject]@{Certificates=@()}; $one=[pscustomobject]@{Certificates=@([pscustomobject]@{RawData=[byte[]](1,2,3)})}
Assert-BetaNewState @('C:\nonexistent') @('svc') $empty ([byte[]](1,2,3)); Check $true 'état neuf'
$script:pathCollision=$true; Reject {Assert-BetaNewState @('C:\nonexistent') @('svc') $empty ([byte[]](1,2,3))} 'collision répertoire'; $script:pathCollision=$false
$script:serviceCollision=$true; Reject {Assert-BetaNewState @('C:\nonexistent') @('svc') $empty ([byte[]](1,2,3))} 'collision service'; $script:serviceCollision=$false
Reject {Assert-BetaNewState @('C:\nonexistent') @('svc') $one ([byte[]](1,2,3))} 'certificat existant'
$rootDer=[byte[]](7,8,9); $rootPin=Get-BetaSha256 $rootDer
$exact=[pscustomobject]@{Certificates=@([pscustomobject]@{RawData=$rootDer;Subject='CN=root';Archived=$false})}
$other=[pscustomobject]@{Certificates=@([pscustomobject]@{RawData=[byte[]](10,11,12);Subject='CN=root';Archived=$false})}
$unrelated=[pscustomobject]@{Certificates=@([pscustomobject]@{RawData=[byte[]](10,11,12);Subject='CN=other';Archived=$false})}
Check (Get-BetaRootAlreadyTrusted $exact $rootDer $rootPin 'CN=root') 'racine exacte acceptée'
Check (-not (Get-BetaRootAlreadyTrusted $empty $rootDer $rootPin 'CN=root')) 'racine absente'
Check (-not (Get-BetaRootAlreadyTrusted $unrelated $rootDer $rootPin 'CN=root')) 'autres CA domaine conservées'
Reject {Get-BetaRootAlreadyTrusted $other $rootDer $rootPin 'CN=root'} 'autre DER même sujet refusé'
Reject {Get-BetaRootAlreadyTrusted $exact $rootDer ('F'*64) 'CN=root'} 'pin de racine différent'
$archived=[pscustomobject]@{Certificates=@([pscustomobject]@{RawData=$rootDer;Subject='CN=root';Archived=$true})}
Reject {Get-BetaRootAlreadyTrusted $archived $rootDer $rootPin 'CN=root'} 'racine archivée refusée'
Check (-not (Test-BetaBytesEqual ([byte[]](7,8,9)) ([byte[]](7,8,10)))) 'comparaison DER octet par octet'
$script:imports=0; $script:rootAudit=@()
function Import-Certificate { param($FilePath,$CertStoreLocation) $script:imports++ }
function Write-CandidateAudit { param($Path,$Action,$Result) $script:rootAudit+=,$Result }
Set-BetaPublicRoot $exact $rootDer $rootPin 'CN=root' 'root.der' 'audit' $false
Check ($script:imports -eq 0 -and $script:rootAudit[-1] -ceq 'root_already_trusted') 'racine exacte sans import avec audit'
Set-BetaPublicRoot $exact $rootDer $rootPin 'CN=root' 'root.der' 'audit' $true
Check ($script:imports -eq 0) 'racine exacte jamais réimportée même avec commutateur'
Reject {Set-BetaPublicRoot $empty $rootDer $rootPin 'CN=root' 'root.der' 'audit' $false} 'import absent sans autorisation refusé'
Set-BetaPublicRoot $empty $rootDer $rootPin 'CN=root' 'root.der' 'audit' $true
Check ($script:imports -eq 1 -and $script:rootAudit[-1] -ceq 'root_imported') 'import explicite simulé'
$script:imports=0
Reject {Set-BetaPublicRoot $other $rootDer $rootPin 'CN=root' 'root.der' 'audit' $true} 'collision CA bloque même import autorisé'
Check ($script:imports -eq 0) 'aucun import après collision'
$shaDefinition=(Get-Item Function:\Get-BetaSha256).ScriptBlock
try {
    function Get-BetaSha256 { param([byte[]]$Bytes) return $rootPin }
    Reject {Get-BetaRootAlreadyTrusted $other $rootDer $rootPin 'CN=root'} 'hash simulé identique ne remplace pas comparaison DER'
} finally { Set-Item Function:\Get-BetaSha256 $shaDefinition }
$prepare=Join-Path (Split-Path $PSScriptRoot) 'Prepare-BetaClientRequest.ps1'
$prepareAst=[Management.Automation.Language.Parser]::ParseFile($prepare,[ref]$tokens,[ref]$errors)
if($errors.Count){throw "Analyse PS5.1 préparation : $($errors[0].Message)"}
foreach($name in @('Assert-BetaRequestContext','Assert-BetaRequestNew','Assert-BetaPublicKitFile','Convert-BetaCsrPemToDer','New-BetaClientRequest')) {
    $def=$prepareAst.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $name},$true)
    if(-not $def){throw "Fonction de préparation absente : $name"}; Invoke-Expression $def.Extent.Text
}
function New-RequestContext {
    [pscustomobject]@{schema='kermaria-beta-client-root-context-v1';scope='PREPRODUCTION_CANDIDATE';machineUuid=$uuid.ToString('D');organization='org';clientId='rdc07';cngKeyName='Kermaria-beta-rdc07-new';rootSha256=$root}
}
$context=New-RequestContext; Assert-BetaRequestContext $context $uuid $root; Check $true 'contexte CSR signé cohérent'
$context=New-RequestContext; Reject {Assert-BetaRequestContext $context ([guid]::Empty) $root} 'UUID CSR vide'
$context=New-RequestContext; $context.machineUuid='bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb'; Reject {Assert-BetaRequestContext $context $uuid $root} 'UUID CSR différent'
$context=New-RequestContext; $context.scope='LAB_ONLY'; Reject {Assert-BetaRequestContext $context $uuid $root} 'scope CSR différent'
$context=New-RequestContext; $context.rootSha256='E'*64; Reject {Assert-BetaRequestContext $context $uuid $root} 'CA CSR différente'
$context=New-RequestContext; $context.clientId='rdc07,admin'; Reject {Assert-BetaRequestContext $context $uuid $root} 'injection CN refusée'
$context=New-RequestContext; $context.organization='org:autre'; Reject {Assert-BetaRequestContext $context $uuid $root} 'injection URI refusée'
$context=New-RequestContext; $context.cngKeyName='../key'; Reject {Assert-BetaRequestContext $context $uuid $root} 'clé CSR invalide'
$context=New-RequestContext; $context.cngKeyName=123; Reject {Assert-BetaRequestContext $context $uuid $root} 'nom CNG exige une chaîne'
$context=New-RequestContext; $context | Add-Member -NotePropertyName serverToken -NotePropertyValue 'fiction'; Reject {Assert-BetaRequestContext $context $uuid $root} 'secret hors contexte refusé'
Assert-BetaRequestNew $false @('C:\fake-request'); Check $true 'préparation neuve acceptée'
foreach($file in @('System.Private.CoreLib.dll','System.Private.Uri.dll','Kermaria.Pki.exe','root.der')) { Assert-BetaPublicKitFile $file; Check $true "fichier public $file" }
foreach($file in @('key.pfx','client.p12','ca.key','private.pem','ca-private.der','client.cred.xml','password.txt','server-secret.json')) { Reject {Assert-BetaPublicKitFile $file} "matériel privé $file" }
Reject {Assert-BetaRequestNew $true @('C:\fake-request')} 'clé CSR existante refusée'
$script:pathCollision=$true; Reject {Assert-BetaRequestNew $false @('C:\fake-request')} 'sortie CSR existante refusée'; $script:pathCollision=$false
# Synthetic bytes exercise only PEM transport and public metadata, never CSR cryptography.
$fakeDer=[byte[]](0x30,0x03,0x01,0x02,0x03)
$pem="-----BEGIN CERTIFICATE REQUEST-----`r`n"+[Convert]::ToBase64String($fakeDer)+"`r`n-----END CERTIFICATE REQUEST-----`r`n"
$converted=Convert-BetaCsrPemToDer $pem
Check (Test-BetaBytesEqual $fakeDer $converted) 'transport CSR PEM vers DER'
Reject {Convert-BetaCsrPemToDer '-----BEGIN PRIVATE KEY-----'} 'PEM privé refusé'
Reject {Convert-BetaCsrPemToDer $pem.Replace('MAMBAgM=','????')} 'base64 CSR invalide'
Reject {Convert-BetaCsrPemToDer ($pem+'extra')} 'PEM CSR avec contenu ajouté refusé'
$request=New-BetaClientRequest (New-RequestContext) $fakeDer
Check ($request.schema -ceq 'kermaria-beta-client-request-v1' -and $request.scope -ceq 'PREPRODUCTION_CANDIDATE') 'schema Request v1'
Check ($request.machineUuid -ceq $uuid.ToString('D') -and $request.clientId -ceq 'rdc07' -and $request.organization -ceq 'org') 'identité publique de demande'
Check ($request.cngKeyName -ceq 'Kermaria-beta-rdc07-new' -and $request.keyReferenceKind -ceq 'CNG_MACHINE_KEY_NAME_ONLY') 'nom de clé étiqueté sans clé privée'
Check ($request.commonName -ceq 'rdc07' -and $request.sanUri -ceq 'urn:kermaria:update:PREPRODUCTION_CANDIDATE:org:rdc07') 'CN et URI de la demande'
Check ($request.csrDerBase64 -ceq [Convert]::ToBase64String($fakeDer) -and $request.csrSha256 -ceq (Get-BetaSha256 $fakeDer)) 'CSR publique et empreinte'
Check (@($request.PSObject.Properties.Name | Where-Object { $_ -match 'private|token|password|pfx' }).Count -eq 0) 'aucun champ privé dans JSON'
$requestGuid=[guid]::Empty; Check ([guid]::TryParseExact($request.requestId,'D',[ref]$requestGuid) -and $requestGuid -ne [guid]::Empty) 'UUID de demande'
$prepareBody=$prepareAst.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Invoke-BetaClientRequest'},$true).Extent.Text
$prior=-1
foreach($term in @('Assert-CandidateMachine','Assert-CandidateBundle','Assert-BetaRequestContext','Assert-BetaRequestNew','New-CandidatePrivate $OutputDirectory','& $pki csr','New-BetaClientRequest','Write-BetaRequestAtomic')) {
    $index=$prepareBody.IndexOf($term,[StringComparison]::Ordinal); Check ($index -gt $prior) "ordre préparation $term"; $prior=$index
}
Check ($prepareBody.Contains('--cn $context.clientId --san-uri $uri')) 'arguments CLI CN et URI'
foreach($forbidden in @('Import-Certificate','Start-Service','msiexec.exe','--initialize-','Remove-Item')) { Check (-not $prepareBody.Contains($forbidden)) "préparation exclut $forbidden" }
$body=$ast.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Invoke-BetaClient'},$true).Extent.Text
$sequence=@('Assert-BetaMachineIdentity','Assert-CandidateBundle','CheckSignature','Assert-BetaProvisioning','Assert-BetaSecureBoot','Assert-BetaNewState','Assert-BetaNoRelatedProduct','New-CandidatePrivate $state','bootstrap-accept','Set-BetaPublicRoot','msiexec.exe','Write-BetaAtomic','--initialize-journal-active','Start-Service')
$previous=-1; foreach($term in $sequence){$index=$body.IndexOf($term,[StringComparison]::Ordinal); Check ($index -gt $previous) "ordre $term"; $previous=$index}
Check (-not $body.Contains('Remove-Item')) 'pas de suppression'
Check (-not $body.Contains(' Connect')) 'pas de commande Connect'
"PASS : $script:count contrôles de prévol et ordre, avec objets fictifs ; aucune installation."
if($NativeMsiPath) {
    $installer=New-Object -ComObject WindowsInstaller.Installer
    $database=$installer.OpenDatabase([IO.Path]::GetFullPath($NativeMsiPath),0)
    try {
        foreach($property in @('ProductCode','UpgradeCode')) {
            $value=@(Get-BetaMsiProperty $database $property)
            if($value.Count -ne 1 -or $value[0] -isnot [string]){throw 'Résultat COM MSI non scalaire.'}
            $parsed=[guid]::Empty
            if(-not [guid]::TryParseExact($value[0],'B',[ref]$parsed) -or $parsed -eq [guid]::Empty){throw 'Identité MSI native invalide.'}
        }
        $version=@(Get-BetaMsiProperty $database 'ProductVersion')
        if($version.Count -ne 1 -or $version[0] -cnotin @('0.4.1','0.4.2')){throw 'Version MSI native incorrecte.'}
        Assert-BetaGatewayPayload $version[0] @(Get-BetaMsiFileNames $database)
        'PASS natif en lecture seule : propriétés et table de fichiers du vrai MSI, sans installation.'
    } finally {
        [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($database)
        [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($installer)
    }
}
