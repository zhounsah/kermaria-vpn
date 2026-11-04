$ErrorActionPreference='Stop'
$qualCred=Import-Clixml -LiteralPath (Join-Path $env:LOCALAPPDATA 'KermariaVPN\KVPNDISQual.cred.xml')
$c2Cred=Import-Clixml -LiteralPath (Join-Path $env:LOCALAPPDATA 'KermariaVPN\KVPC2Disposable.cred.xml')
$material=Invoke-Command -ComputerName 'KERMARIA-SRV-01.home.bzh' -ArgumentList $qualCred -ScriptBlock {
    param($cred)
    $vm=Get-VM -Id ([guid]'40900de7-8bf6-434e-8575-e626c52ecd14')
    if($vm.Name -ne 'KVP-P10-NDIS-QUAL-01'){throw 'QUAL VM mismatch'}
    Invoke-Command -VMId $vm.Id -Credential $cred -ScriptBlock {
        $p='C:\LAB_ONLY\KVP-AGENT-mvp-20261104-1615\Prepare-PilotProfile-LAB-UTF8BOM.ps1'
        $thumb='EF46841B44C23B4A01BE6A94C101141CA9121743'
        $sig=Get-AuthenticodeSignature $p
        if($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Thumbprint -ne $thumb -or (Get-FileHash $p -Algorithm SHA256).Hash -ne '0C69243317DC9DBEB4F455C0ECE1EF4682A6EC0EE7AF91AE4498F0251A5BE415'){throw 'QUAL signed preparer mismatch'}
        [pscustomobject]@{Script=[IO.File]::ReadAllBytes($p);PublicCert=(Get-Item "Cert:\LocalMachine\My\$thumb").Export([Security.Cryptography.X509Certificates.X509ContentType]::Cert)}
    }
}
$result=Invoke-Command -ComputerName 'KERMARIA-SRV-01.home.bzh' -ArgumentList $c2Cred,$material.Script,$material.PublicCert -ScriptBlock {
    param($cred,$scriptBytes,$certBytes)
    $vm=Get-VM -Id ([guid]'69cc8775-23ae-4651-90e7-1804cf8ad68b')
    $checkpoint=@(Get-VMSnapshot -VM $vm|Where-Object Id -eq ([guid]'c64ff38c-d29f-41be-8496-582400930922'))
    $nics=@(Get-VMNetworkAdapter -VM $vm)
    if($vm.Name -ne 'KVP-P10D-C2-DISPOSABLE-20261104' -or $vm.State -ne 'Running' -or $checkpoint.Count -ne 1 -or $nics.Count -ne 1 -or $nics[0].SwitchId -ne ([guid]'f0e42b40-096d-4807-aa63-e3dc077f5a96')){throw 'C2 rollback/isolation mismatch'}
    Invoke-Command -VMId $vm.Id -Credential $cred -ArgumentList $scriptBytes,$certBytes -ScriptBlock {
        param($scriptBytes,$certBytes)
        $ErrorActionPreference='Stop'
        if($env:COMPUTERNAME -ne 'KVP-P10D-C2'){throw 'C2 guest mismatch'}
        $policy=@(Get-ExecutionPolicy -List)
        if((Get-ExecutionPolicy).ToString() -ne 'Restricted' -or @($policy|Where-Object { $_.Scope.ToString() -in @('MachinePolicy','UserPolicy') -and $_.ExecutionPolicy.ToString() -ne 'Undefined' }).Count -ne 0){throw 'C2 execution policy preflight mismatch'}
        $pnp=Get-PnpDevice -InstanceId 'ROOT\DEVGEN\{7BE5C70E-7AA8-C14A-B9DF-FED88F087314}'
        $driver=Get-CimInstance Win32_SystemDriver -Filter "Name='KermariaVpnLab'"
        $service=Get-CimInstance Win32_Service -Filter "Name='KermariaVpnLabAgent'"
        if($pnp.Status -ne 'OK' -or $driver.State -ne 'Running' -or $service.State -ne 'Stopped' -or (Get-FileHash $driver.PathName -Algorithm SHA256).Hash -ne '99BA3F191D22E902A649D56FBB47F3EB6626CA6337A6B91FEC60513BCC97E267'){throw 'C2 driver/service mismatch'}
        $root='C:\LAB_ONLY\KVP-AGENT-mvp-20261104-1615'
        $certPath=Join-Path $root 'qual-preparer-signer-public.cer'
        $scriptPath=Join-Path $root 'Prepare-PilotProfile-LAB-UTF8BOM-SIGNED.ps1'
        if((Test-Path $certPath) -or (Test-Path $scriptPath)){throw 'C2 signed artifact already present'}
        $public=[Security.Cryptography.X509Certificates.X509Certificate2]::new([byte[]]$certBytes)
        if($public.Thumbprint -ne 'EF46841B44C23B4A01BE6A94C101141CA9121743' -or $public.HasPrivateKey -or (Test-Path "Cert:\LocalMachine\Root\$($public.Thumbprint)") -or (Test-Path "Cert:\LocalMachine\TrustedPublisher\$($public.Thumbprint)")){throw 'C2 signer trust preflight mismatch'}
        [IO.File]::WriteAllBytes($certPath,[byte[]]$certBytes)
        [IO.File]::WriteAllBytes($scriptPath,[byte[]]$scriptBytes)
        if((Get-FileHash $scriptPath -Algorithm SHA256).Hash -ne '0C69243317DC9DBEB4F455C0ECE1EF4682A6EC0EE7AF91AE4498F0251A5BE415'){throw 'C2 signed script hash mismatch'}
        $rootImport=Import-Certificate -FilePath $certPath -CertStoreLocation Cert:\LocalMachine\Root -ErrorAction Stop
        $publisherImport=Import-Certificate -FilePath $certPath -CertStoreLocation Cert:\LocalMachine\TrustedPublisher -ErrorAction Stop
        Set-ExecutionPolicy -Scope LocalMachine -ExecutionPolicy AllSigned -Force -ErrorAction Stop
        $sig=Get-AuthenticodeSignature $scriptPath
        [pscustomobject]@{Utc=[DateTime]::UtcNow.ToString('o');Guest=$env:COMPUTERNAME;PolicyBefore=@($policy|Select-Object Scope,ExecutionPolicy);PolicyAfter=@(Get-ExecutionPolicy -List|Select-Object Scope,ExecutionPolicy);EffectivePolicy=(Get-ExecutionPolicy).ToString();SignerThumbprint=$public.Thumbprint;PublicOnly=(-not $public.HasPrivateKey);RootImportCount=@($rootImport).Count;PublisherImportCount=@($publisherImport).Count;ScriptHash=(Get-FileHash $scriptPath -Algorithm SHA256).Hash;ScriptSignature=$sig.Status.ToString();ProfileTargetExists=(Test-Path 'C:\ProgramData\KermariaVPN\MVP-20261104-1615\profiles.json')}
    }
}
$result|ConvertTo-Json -Depth 7|Set-Content -LiteralPath (Join-Path $PSScriptRoot 'c2-signed-preparer-policy.json') -Encoding utf8
$result|Select-Object Utc,Guest,EffectivePolicy,SignerThumbprint,PublicOnly,RootImportCount,PublisherImportCount,ScriptHash,ScriptSignature,ProfileTargetExists|ConvertTo-Json
