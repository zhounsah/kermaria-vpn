[CmdletBinding()]
param([Parameter(Mandatory)][string]$EvidenceDirectory)
$ErrorActionPreference='Stop'
$project='C:\Users\zhounsah\Documents\Dev\Kermaria VPN'
$out=[IO.Path]::GetFullPath($EvidenceDirectory)
if(!$out.StartsWith($project+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'EVIDENCE_OUTSIDE_PROJECT'}
$bridge=Join-Path $project '.codex/qualification/managed-adapters-chat-20261111/Invoke-KVP-LabGuest.ps1'
$checker={
    $ErrorActionPreference='Stop'
    $controller=$env:COMPUTERNAME -eq 'KVP-MCTRL-LAB'
    $thumb=if($controller){'7D1F4B24C6E4DD23EE3B000F1C7DD8186EE58566'}else{'A735F6940CD8C3CFC9DDEF2041EDCC5A4D11D7FB'}
    $pin=if($controller){'2B8870B077DA114AD0CE7B6832B674085DB35CCA451DF61F400ACAB01DBFAF66'}else{'9BBABA5591E91D41E1BC93DF56EE8AD69B22DCECC2724B616571A045E2B181ED'}
    $uuid=if($controller){'28a326a2-2bb1-4480-899e-71825c2b9405'}else{'ad8b4d49-9fc3-420a-885f-636d2980675c'}
    $purpose=if($controller){'1.3.6.1.5.5.7.3.1'}else{'1.3.6.1.5.5.7.3.2'}
    $dir='C:\LAB_ONLY\certs90-g0-g8-20261114'
    $result=[ordered]@{utc=[DateTimeOffset]::UtcNow.ToString('o');computer=$env:COMPUTERNAME;mode='LAB_ONLY';privateKeyExported=$false;policySigned=$false;pass=$false}
    try {
        if($env:COMPUTERNAME -notin @('KVP-MCTRL-LAB','KVP-SPEED8-CLI') -or (Get-CimInstance Win32_ComputerSystemProduct).UUID -ne $uuid -or
            [Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ne 'S-1-5-18'){throw 'SYSTEM_AND_EXACT_GUEST_REQUIRED'}
        $cert=Get-Item ('Cert:\LocalMachine\My\'+$thumb)
        if(!$cert.HasPrivateKey -or $cert.GetCertHashString('SHA256') -ne $pin){throw 'EXPECTED_90_DAY_IDENTITY_REQUIRED'}
        $eku=@($cert.Extensions|Where-Object {$_ -is [Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]}|ForEach-Object {$_.EnhancedKeyUsages}|ForEach-Object {$_.Value})
        $dns=$cert.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::DnsName,$false)
        if($eku.Count -ne 1 -or $eku[0] -ne $purpose -or $dns -ine ($env:COMPUTERNAME+'.lab.home.bzh')){throw 'EKU_OR_DNS_IDENTITY_MISMATCH'}
        $chain=[Security.Cryptography.X509Certificates.X509Chain]::new()
        try {
            $chain.ChainPolicy.RevocationMode='Online';$chain.ChainPolicy.RevocationFlag='ExcludeRoot';$chain.ChainPolicy.UrlRetrievalTimeout=[TimeSpan]::FromSeconds(5)
            $chain.ChainPolicy.ApplicationPolicy.Add([Security.Cryptography.Oid]::new($purpose))
            $valid=$chain.Build($cert)
            if(!$valid -or $chain.ChainElements.Count -ne 2 -or $chain.ChainElements[1].Certificate.GetCertHashString('SHA256') -ne 'FEB7EFCD197400543841FCAD35AECD4E115BC6EBCD2D0098531713A2ECA74319'){throw 'CHAIN_ONLINE_OR_PINNED_CA_REFUSED'}
            $result.chainOnline=$valid
        }finally{$chain.Dispose()}
        $key=[Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPrivateKey($cert)
        try {
            if($key.KeySize -ne 256 -or $key.Key.ExportPolicy.ToString() -ne 'None'){throw 'NON_EXPORTABLE_P256_REQUIRED'}
            $data=[Text.Encoding]::ASCII.GetBytes('KVP-TLS-KEY-POSSESSION-90D-20261114')
            $signature=$key.SignData($data,[Security.Cryptography.HashAlgorithmName]::SHA256)
            $public=[Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPublicKey($cert)
            try {if(!$public.VerifyData($data,$signature,[Security.Cryptography.HashAlgorithmName]::SHA256)){throw 'POSSESSION_PROOF_FAILED'}}finally{$public.Dispose()}
            $result.keyExportPolicy=$key.Key.ExportPolicy.ToString();$result.localSystemKeyUsable=$true
        }finally{$key.Dispose()}
        $result.sha256=$pin;$result.thumbprint=$thumb;$result.subject=$cert.Subject;$result.dns=$dns;$result.eku=$eku
        $result.notBeforeUtc=$cert.NotBefore.ToUniversalTime().ToString('o');$result.notAfterUtc=$cert.NotAfter.ToUniversalTime().ToString('o')
        $result.validityDays=($cert.NotAfter-$cert.NotBefore).TotalDays
        [IO.File]::WriteAllBytes((Join-Path $dir 'system-certificate.cer'),$cert.RawData)
        $result.pass=$true
    }catch{$result.errorType=$_.Exception.GetType().Name;$result.error=$_.Exception.Message}
    [IO.File]::WriteAllText((Join-Path $dir 'system-proof.json'),($result|ConvertTo-Json -Depth 6),[Text.UTF8Encoding]::new($false))
    if(!$result.pass){exit 1}
}
$encoded=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($checker.ToString()))
foreach($role in @('Controller','Client')) {
    $runner={
        $dir='C:\LAB_ONLY\certs90-g0-g8-20261114';$name='KVP-Certs90-System-20261114'
        if(Test-Path $dir){throw 'PRESERVE_EXISTING_CERTS90_CAMPAIGN'}
        New-Item -ItemType Directory $dir|Out-Null
        & icacls.exe $dir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F'|Out-Null
        if($LASTEXITCODE -ne 0){throw 'CAMPAIGN_ACL_FAILED'}
        if(Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue){throw 'PRESERVE_EXISTING_TASK'}
        $file=Join-Path $dir 'Check-System.ps1'
        [IO.File]::WriteAllText($file,[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('CHECKER_BASE64')),[Text.UTF8Encoding]::new($false))
        $action=New-ScheduledTaskAction -Execute 'powershell.exe' -Argument ('-NoProfile -NonInteractive -File "'+$file+'"')
        $principal=New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
        try {
            Register-ScheduledTask -TaskName $name -Action $action -Principal $principal|Out-Null
            Start-ScheduledTask -TaskName $name
            $deadline=[DateTimeOffset]::UtcNow.AddSeconds(30)
            do{Start-Sleep -Milliseconds 500;$state=(Get-ScheduledTask $name).State}while((!(Test-Path "$dir\system-proof.json") -or $state -eq 'Running') -and [DateTimeOffset]::UtcNow -lt $deadline)
            if(!(Test-Path "$dir\system-proof.json")){throw 'SYSTEM_PROOF_UNAVAILABLE'}
            $proof=Get-Content "$dir\system-proof.json" -Raw|ConvertFrom-Json
            $proof|Add-Member -NotePropertyName taskResult -NotePropertyValue (Get-ScheduledTaskInfo $name).LastTaskResult
            [pscustomobject]@{proof=$proof;certificateDer=if(Test-Path "$dir\system-certificate.cer"){[Convert]::ToBase64String([IO.File]::ReadAllBytes("$dir\system-certificate.cer"))}else{$null}}|ConvertTo-Json -Depth 8
        }finally{Unregister-ScheduledTask -TaskName $name -Confirm:$false}
    }
    $response=& $bridge -Role $role -ScriptBlock ([scriptblock]::Create($runner.ToString().Replace('CHECKER_BASE64',$encoded)))|ConvertFrom-Json
    New-Item -ItemType Directory -Force $out|Out-Null
    $leaf=$role.ToLowerInvariant()
    $response.proof|ConvertTo-Json -Depth 8|Set-Content (Join-Path $out ($leaf+'-system-proof.json')) -Encoding utf8
    if($response.certificateDer){[IO.File]::WriteAllBytes((Join-Path $out ($leaf+'.cer')),[Convert]::FromBase64String($response.certificateDer))}
    Write-Output "$role : pass=$($response.proof.pass) LocalSystem=$($response.proof.localSystemKeyUsable)"
    if(!$response.proof.pass -or $response.proof.taskResult -ne 0){throw ('SYSTEM_CERTIFICATE_PROOF_FAILED_'+$role)}
}
