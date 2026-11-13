param(
    [Parameter(Mandatory)][string]$RootDirectory,
    [Parameter(Mandatory)][string[]]$ArtifactPath,
    [switch]$VerifyOnly,
    [string]$RunDirectory='C:\Users\zhounsah\AppData\Local\KermariaVPN\BuildRuns\rc2-integration-20261107\mission-v2-13'
)
$ErrorActionPreference='Stop'
$signer=Get-Content -LiteralPath (Join-Path $RunDirectory 'public\candidate-code-signer.json') -Raw|ConvertFrom-Json
if($signer.thumbprint -ne '9D8998402356D0CA68ADFD4A3BF4738328B2E5F4'){throw 'Signataire candidat non approuvé.'}
$root=[IO.Path]::GetFullPath($RootDirectory).TrimEnd('\')
$files=@(foreach($path in $ArtifactPath){$full=[IO.Path]::GetFullPath($path);if(-not $full.StartsWith($root+'\',[StringComparison]::OrdinalIgnoreCase) -or [IO.Path]::GetExtension($full) -notin @('.exe','.dll','.ps1','.msi')){throw 'Artefact hors du périmètre de signature.'};[ordered]@{path=$full;relative=$full.Substring($root.Length+1);beforeSha256=(Get-FileHash -LiteralPath $full).Hash}})
$credential=Import-Clixml -LiteralPath (Join-Path $RunDirectory 'private\Server.cred.xml')
$hostSession=New-PSSession -ComputerName KERMARIA-SRV-01.home.bzh
try {
    $stage=Invoke-Command -Session $hostSession -ArgumentList $credential -ScriptBlock {param($cred)$script:signingGuest=New-PSSession -VMId '5e5f9cc6-3c44-47db-b4b4-80926b87e78d' -Credential $cred;Invoke-Command -Session $script:signingGuest -ScriptBlock {if($env:COMPUTERNAME -ne 'KVP-V213-SRV'){throw 'Signature hors de la VM candidate.'};$p='C:\KermariaVPN-Staging\V213\Signing\'+[guid]::NewGuid().ToString('N');New-Item -ItemType Directory -Path $p -Force|Out-Null;$p}}
    foreach($item in $files) {
        $stream=[IO.File]::OpenRead($item.path)
        try{$buffer=New-Object byte[] (2MB);$offset=0L;while(($count=$stream.Read($buffer,0,$buffer.Length)) -gt 0){$chunk=[Convert]::ToBase64String($buffer,0,$count);Invoke-Command -Session $hostSession -ArgumentList $stage,$item.relative,$offset,$chunk -ScriptBlock {param($stage,$relative,$offset,$chunk)Invoke-Command -Session $script:signingGuest -ArgumentList $stage,$relative,$offset,$chunk -ScriptBlock {param($stage,$relative,$offset,$chunk)$p=Join-Path $stage $relative;if($offset -eq 0){New-Item -ItemType Directory -Path (Split-Path $p) -Force|Out-Null};$mode=if($offset -eq 0){[IO.FileMode]::CreateNew}else{[IO.FileMode]::Open};$f=[IO.FileStream]::new($p,$mode,[IO.FileAccess]::Write,[IO.FileShare]::None);try{if($f.Length -ne $offset){throw 'Transfert non séquentiel.'};$bytes=[Convert]::FromBase64String($chunk);$f.Position=$offset;$f.Write($bytes,0,$bytes.Length)}finally{$f.Dispose()}}};$offset+=$count}}finally{$stream.Dispose()}
    }
    $request=$files|ConvertTo-Json -Depth 5 -Compress
    $proof=Invoke-Command -Session $hostSession -ArgumentList $stage,$request,$signer.thumbprint,([bool]$VerifyOnly) -ScriptBlock {param($stage,$request,$thumb,$verifyOnly)Invoke-Command -Session $script:signingGuest -ArgumentList $stage,$request,$thumb,$verifyOnly -ScriptBlock {
        param($stage,$request,$thumb,$verifyOnly)
        $ErrorActionPreference='Stop';$cert=Get-Item -LiteralPath ('Cert:\LocalMachine\My\'+$thumb)
        $entries=ConvertFrom-Json -InputObject $request
        $signed=@(foreach($entry in $entries){$p=[IO.Path]::GetFullPath((Join-Path $stage $entry.relative));if(-not $p.StartsWith($stage+'\',[StringComparison]::OrdinalIgnoreCase) -or (Get-FileHash $p).Hash -ne $entry.beforeSha256){throw 'Requête de signature altérée.'};$signature=if($verifyOnly){Get-AuthenticodeSignature -LiteralPath $p}else{Set-AuthenticodeSignature -LiteralPath $p -Certificate $cert -HashAlgorithm SHA256};if($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Thumbprint -ne $thumb){throw 'Signature Authenticode candidate refusée.'};[ordered]@{relative=$entry.relative;beforeSha256=$entry.beforeSha256;sha256=(Get-FileHash $p).Hash;bytes=(Get-Item $p).Length}})
        $json=[ordered]@{schema='kermaria-remote-signing-v1';scope='PREPRODUCTION_CANDIDATE';utc=[DateTimeOffset]::UtcNow.ToString('o');signer=$thumb;privateKeyExported=$false;files=$signed}|ConvertTo-Json -Depth 6 -Compress
        Add-Type -AssemblyName System.Security
        $cms=[Security.Cryptography.Pkcs.SignedCms]::new([Security.Cryptography.Pkcs.ContentInfo]::new([Text.Encoding]::UTF8.GetBytes($json)),$true)
        $cmsSigner=[Security.Cryptography.Pkcs.CmsSigner]::new($cert);$cmsSigner.IncludeOption=[Security.Cryptography.X509Certificates.X509IncludeOption]::EndCertOnly;$cmsSigner.DigestAlgorithm=[Security.Cryptography.Oid]::new('2.16.840.1.101.3.4.2.1');$cms.ComputeSignature($cmsSigner)
        [IO.File]::WriteAllText((Join-Path $stage 'signature-proof.json'),$json,[Text.UTF8Encoding]::new($false));[IO.File]::WriteAllBytes((Join-Path $stage 'signature-proof.p7s'),$cms.Encode())
        [pscustomobject]@{json=$json;signatureBase64=[Convert]::ToBase64String($cms.Encode())}
    }}
    try{Add-Type -AssemblyName System.Security.Cryptography.Pkcs}catch{Add-Type -AssemblyName System.Security}
    $cms=[Security.Cryptography.Pkcs.SignedCms]::new([Security.Cryptography.Pkcs.ContentInfo]::new([Text.Encoding]::UTF8.GetBytes($proof.json)),$true)
    $cms.Decode([Convert]::FromBase64String($proof.signatureBase64));$cms.CheckSignature($true)
    if($cms.SignerInfos.Count -ne 1 -or $cms.SignerInfos[0].Certificate.Thumbprint -ne $signer.thumbprint){throw 'Signataire de preuve inattendu.'}
    $result=$proof.json|ConvertFrom-Json
    foreach($entry in $result.files) {
        $destination=Join-Path $root $entry.relative
        $output=[IO.FileStream]::new($destination,[IO.FileMode]::Create,[IO.FileAccess]::Write,[IO.FileShare]::None)
        try{for($offset=0L;$offset -lt $entry.bytes;){$count=[int][math]::Min(2MB,$entry.bytes-$offset);$chunk=Invoke-Command -Session $hostSession -ArgumentList $stage,$entry.relative,$offset,$count -ScriptBlock {param($stage,$relative,$offset,$count)Invoke-Command -Session $script:signingGuest -ArgumentList $stage,$relative,$offset,$count -ScriptBlock {param($stage,$relative,$offset,$count)$f=[IO.File]::OpenRead((Join-Path $stage $relative));try{$f.Position=$offset;$bytes=New-Object byte[] $count;$n=0;while($n -lt $count){$read=$f.Read($bytes,$n,$count-$n);if(-not $read){throw 'Artefact signé tronqué.'};$n+=$read};[Convert]::ToBase64String($bytes)}finally{$f.Dispose()}}};$bytes=[Convert]::FromBase64String($chunk);$output.Write($bytes,0,$bytes.Length);$offset+=$bytes.Length};$output.Flush($true)}finally{$output.Dispose()}
        if((Get-FileHash -LiteralPath $destination).Hash -ne $entry.sha256){throw 'Artefact signé non conforme à la preuve CMS.'}
    }
    $name='remote-signing-'+[guid]::NewGuid().ToString('N')
    [IO.File]::WriteAllText((Join-Path $RunDirectory ('evidence\'+$name+'.json')),$proof.json,[Text.UTF8Encoding]::new($false));[IO.File]::WriteAllBytes((Join-Path $RunDirectory ('evidence\'+$name+'.p7s')),[Convert]::FromBase64String($proof.signatureBase64))
    [pscustomobject]@{signer=$signer.thumbprint;files=$result.files.Count;stage=$stage;proof=$name;privateKeyExported=$false}
}finally{Invoke-Command -Session $hostSession -ScriptBlock {if($script:signingGuest){Remove-PSSession $script:signingGuest}} -ErrorAction SilentlyContinue;Remove-PSSession $hostSession}
