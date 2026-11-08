param(
    [Parameter(Mandatory)][string]$MsiPath,
    [Parameter(Mandatory)][string]$Version,
    [Parameter(Mandatory)][string]$ExpectedSha256,
    [Parameter(Mandatory)][string]$ClientId,
    [Parameter(Mandatory)][string]$EvidenceDirectory
)
$ErrorActionPreference='Stop'
if($env:COMPUTERNAME -ne 'KVP-V213-SRV'){throw 'Publication limitée au serveur de qualification V213.'}
if((Get-FileHash -LiteralPath $MsiPath).Hash -ne $ExpectedSha256){throw 'Paquet non conforme.'}
if(Test-Path -LiteralPath $EvidenceDirectory){throw 'Preuve existante ; nouvelle tentative à examiner.'}
$cfg=Get-Content 'C:\ProgramData\KermariaVPN\Candidate\ControlApi\service.json' -Raw|ConvertFrom-Json
$update=Get-Content (Join-Path $cfg.updateRoot 'update-config.json') -Raw|ConvertFrom-Json
if($cfg.mode -ne 'PREPRODUCTION_CANDIDATE' -or $update.mode -ne $cfg.mode){throw 'Périmètre incohérent.'}
$store=Get-Content (Join-Path $cfg.updateRoot 'store\update-store.v1.json') -Raw|ConvertFrom-Json
$events=@($store.events|Where-Object {$_.organization -eq $cfg.organization -and $_.operation -eq 'catalog'})
$prior=if($events.Count){[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($events[-1].catalog.payload))|ConvertFrom-Json}else{$null}
$revision=if($prior){[long]$prior.revision+1}else{1L}
[object[]]$packages=@()
if($prior){$packages=@($prior.packages)}
if(@($packages|Where-Object version -eq $Version).Count){throw 'Version déjà présente ; ne pas réassocier son contenu.'}
$sequence=if($packages.Count){1L+[long](($packages|Measure-Object sequence -Maximum).Maximum)}else{1L}
$signer='C:\KermariaVPN-Staging\V213\metadata-signer\metadata-signer\Kermaria.UpdateSigner.exe'
$env:KVPN_CANDIDATE_UPDATE_SIGNER='PREPRODUCTION_CANDIDATE';$env:KVPN_LAB_UPDATE_SIGNER=$null
$env:KVPN_CANDIDATE_SIGNER_AUDIT=Join-Path $cfg.updateRoot 'signing-audit.jsonl'
New-Item -ItemType Directory -Path $EvidenceDirectory|Out-Null
function Write-Json($value,$path){[IO.File]::WriteAllText($path,($value|ConvertTo-Json -Depth 18),[Text.UTF8Encoding]::new($false))}
function Sign([string[]]$arguments){& $signer @arguments|Out-Null;if($LASTEXITCODE -ne 0){throw 'Signature métadonnées refusée.'}}
function Post([string]$path,$body,[string]$label,[string]$contentType='application/json',[switch]$File) {
    $headers=@{Authorization='Bearer '+$cfg.adminToken;'Idempotency-Key'=[guid]::NewGuid().ToString('D');'X-Action-Reason'='V213 qualification native ciblée'}
    if($File){$response=Invoke-WebRequest -UseBasicParsing -Uri ('http://127.0.0.1:5090'+$path) -Headers $headers -Method Post -ContentType $contentType -InFile $body}
    else{$response=Invoke-WebRequest -UseBasicParsing -Uri ('http://127.0.0.1:5090'+$path) -Headers $headers -Method Post -ContentType $contentType -Body $body}
    $record=[ordered]@{utc=[DateTimeOffset]::UtcNow.ToString('o');path=$path;http=[int]$response.StatusCode;body=($response.Content|ConvertFrom-Json)}
    Write-Json $record (Join-Path $EvidenceDirectory ($label+'.json'))
    $record
}
Sign @('package',$update.orderSignerCertificateSha256,$MsiPath,(Join-Path $EvidenceDirectory 'package-signature.json'))
$pkg=Get-Content (Join-Path $EvidenceDirectory 'package-signature.json') -Raw|ConvertFrom-Json
$new=[ordered]@{version=$Version;sequence=$sequence;sha256=$pkg.sha256;size=$pkg.size;signature=$pkg.signature;revoked=$false}
$catalog=[ordered]@{organization=$cfg.organization;revision=$revision;expiresAt=[DateTimeOffset]::UtcNow.AddHours(24).ToString('o');packages=$packages+@($new)}
Write-Json $catalog (Join-Path $EvidenceDirectory 'catalog.json')
Sign @('catalog',$update.orderSignerCertificateSha256,$cfg.organization,(Join-Path $EvidenceDirectory 'catalog.json'),(Join-Path $EvidenceDirectory 'catalog-signed.json'))
$responses=@()
$responses+=Post '/api/v1/updates/catalogs' ([IO.File]::ReadAllBytes((Join-Path $EvidenceDirectory 'catalog-signed.json'))) '01-catalog'
$responses+=Post ("/api/v1/updates/packages/${Version}?catalogRevision=$revision") $MsiPath '02-package' 'application/octet-stream' -File
$body=@{catalogRevision=$revision}|ConvertTo-Json -Compress
$responses+=Post "/api/v1/updates/packages/$Version/approval" $body '03-approval'
$responses+=Post "/api/v1/updates/packages/$Version/publish" $body '04-publication'
$rollout=[ordered]@{catalogRevision=$revision;version=$Version;clients=@($ClientId);notBefore=[DateTimeOffset]::UtcNow.ToString('o');batchSize=1;intervalMinutes=1}
$responses+=Post '/api/v1/updates/rollouts' ($rollout|ConvertTo-Json -Compress) '05-rollout'
[pscustomobject]@{version=$Version;clientId=$ClientId;revision=$revision;packageSha256=$pkg.sha256;responses=$responses}
