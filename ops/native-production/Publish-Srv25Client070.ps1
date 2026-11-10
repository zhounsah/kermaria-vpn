param([Parameter(Mandatory)][string]$MsiPath)
$ErrorActionPreference='Stop'
$expected='7A72E2BBFB0791C733933763E4ABFE81633A84C71A5A01B0AE5E0B5EA83ED74B'
if((Get-FileHash -LiteralPath $MsiPath -Algorithm SHA256).Hash -cne $expected){throw 'MSI candidat different'}
$session=New-PSSession -ComputerName KERMARIA-SRV-25.home.bzh
try{
    Invoke-Command -Session $session -ScriptBlock {
        $ErrorActionPreference='Stop'
        if($env:COMPUTERNAME -cne 'KERMARIA-SRV-25' -or [guid](Get-CimInstance Win32_ComputerSystemProduct).UUID -ne [guid]'B3DFA8ED-61F4-4C32-8580-FD1A54E94CE7'){throw 'Serveur different'}
        $root='C:\KermariaQualification\Publish070-20261110'
        if(Test-Path -LiteralPath $root){throw 'Publication deja engagee ; lire les preuves avant reprise'}
        New-Item -ItemType Directory -Path $root|Out-Null
        $acl=[Security.AccessControl.DirectorySecurity]::new();$acl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'));$acl.SetAccessRuleProtection($true,$false)
        foreach($sid in @('S-1-5-18','S-1-5-32-544')){$acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new($sid),'FullControl','ContainerInherit,ObjectInherit','None','Allow'))}
        Set-Acl -LiteralPath $root -AclObject $acl
    }
    Copy-Item -LiteralPath $MsiPath -Destination 'C:\KermariaQualification\Publish070-20261110\Kermaria-VPN-0.7.0.msi' -ToSession $session
    Invoke-Command -Session $session -ArgumentList $expected -ScriptBlock {
        param($sha)
        $ErrorActionPreference='Stop'
        $root='C:\KermariaQualification\Publish070-20261110';$msi=Join-Path $root 'Kermaria-VPN-0.7.0.msi'
        if((Get-FileHash -LiteralPath $msi).Hash -cne $sha -or (Get-AuthenticodeSignature -LiteralPath $msi).Status -ne 'Valid'){throw 'Integrite ou signature MSI refusee'}
        $cfg=Get-Content 'C:\ProgramData\KermariaVPN\Candidate\ControlApi\service.json' -Raw|ConvertFrom-Json
        $update=Get-Content (Join-Path $cfg.updateRoot 'update-config.json') -Raw|ConvertFrom-Json
        if($cfg.mode -cne 'PREPRODUCTION_CANDIDATE' -or $update.mode -cne $cfg.mode){throw 'Perimetre de publication different'}
        $events=@((Get-Content (Join-Path $cfg.updateRoot 'store\update-store.v1.json') -Raw|ConvertFrom-Json).events|Where-Object {$_.organization -eq $cfg.organization -and $_.operation -eq 'catalog'})
        $prior=if($events.Count){[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($events[-1].catalog.payload))|ConvertFrom-Json}else{$null}
        $revision=if($prior){[long]$prior.revision+1}else{1L};$packages=if($prior){@($prior.packages)}else{@()}
        if(@($packages|Where-Object version -eq '0.7.0').Count){throw 'Version 0.7.0 deja associee'}
        $sequence=if(@($packages).Count){1L+[long](($packages|Measure-Object sequence -Maximum).Maximum)}else{1L}
        $signer='C:\KermariaQualification\V213-SRV25\metadata\metadata-signer\Kermaria.UpdateSigner.exe'
        $env:KVPN_CANDIDATE_UPDATE_SIGNER='PREPRODUCTION_CANDIDATE';$env:KVPN_LAB_UPDATE_SIGNER=$null
        $env:KVPN_CANDIDATE_SIGNER_AUDIT=Join-Path $cfg.updateRoot 'signing-audit.jsonl'
        function Sign([string[]]$arguments){& $signer @arguments|Out-Null;if($LASTEXITCODE -ne 0){throw 'Signature de metadonnees refusee'}}
        function Json($value,[string]$name){[IO.File]::WriteAllText((Join-Path $root $name),($value|ConvertTo-Json -Depth 18),[Text.UTF8Encoding]::new($false))}
        function Post([string]$path,$body,[string]$label,[switch]$File){
            $headers=@{Authorization='Bearer '+$cfg.adminToken;'Idempotency-Key'=[guid]::NewGuid().ToString('D');'X-Action-Reason'='Publication candidat client 0.7.0 ; installation manuelle par administrateur'}
            try{
                if($File){$r=Invoke-WebRequest -UseBasicParsing -Uri ('http://127.0.0.1:'+$cfg.port+$path) -Headers $headers -Method Post -ContentType 'application/octet-stream' -InFile $body}
                else{$r=Invoke-WebRequest -UseBasicParsing -Uri ('http://127.0.0.1:'+$cfg.port+$path) -Headers $headers -Method Post -ContentType 'application/json' -Body $body}
                Json ([ordered]@{path=$path;http=[int]$r.StatusCode;body=($r.Content|ConvertFrom-Json)}) ($label+'.json')
            }catch{Json ([ordered]@{path=$path;failed=$true;exceptionType=$_.Exception.GetType().Name}) ($label+'.json');throw}
        }
        Sign @('package',$update.orderSignerCertificateSha256,$msi,(Join-Path $root 'package-signature.json'))
        $pkg=Get-Content (Join-Path $root 'package-signature.json') -Raw|ConvertFrom-Json
        $new=[ordered]@{version='0.7.0';sequence=$sequence;sha256=$pkg.sha256;size=$pkg.size;signature=$pkg.signature;revoked=$false}
        Json ([ordered]@{organization=$cfg.organization;revision=$revision;expiresAt=[DateTimeOffset]::UtcNow.AddDays(1).ToString('o');packages=@($packages)+@($new)}) 'catalog.json'
        Sign @('catalog',$update.orderSignerCertificateSha256,$cfg.organization,(Join-Path $root 'catalog.json'),(Join-Path $root 'catalog-signed.json'))
        Post '/api/v1/updates/catalogs' ([IO.File]::ReadAllBytes((Join-Path $root 'catalog-signed.json'))) '01-catalog'
        Post ("/api/v1/updates/packages/0.7.0?catalogRevision=$revision") $msi '02-package' -File
        $body=@{catalogRevision=$revision}|ConvertTo-Json -Compress
        Post '/api/v1/updates/packages/0.7.0/approval' $body '03-approval'
        Post '/api/v1/updates/packages/0.7.0/publish' $body '04-publication'
        $result=[ordered]@{version='0.7.0';sha256=$sha;catalogRevision=$revision;sequence=$sequence;published=$true;rolloutCreated=$false;clientInstalled=$false;nativeServerProtocolsActivated=$false;limitation='Candidat client ; profils natifs LAB_ONLY. Integration serveur Windows et droits natifs non deployes.';utc=[DateTime]::UtcNow.ToString('O')}
        Json $result 'result.json';$result|ConvertTo-Json
    }
}finally{Remove-PSSession $session}
