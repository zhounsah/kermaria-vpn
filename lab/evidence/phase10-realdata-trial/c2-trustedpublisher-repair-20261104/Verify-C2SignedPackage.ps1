$ErrorActionPreference='Stop'
$cred=Import-Clixml 'C:\Users\zhounsah\AppData\Local\KermariaVPN\KVPC2Disposable.cred.xml'
$id=[guid]'69cc8775-23ae-4651-90e7-1804cf8ad68b'
$result=Invoke-Command -ComputerName 'KERMARIA-SRV-01.home.bzh' -ArgumentList $cred,$id -ScriptBlock {
    param($cred,$id)
    $vm=Get-VM -Id $id
    if($vm.Name -ne 'KVP-P10D-C2-DISPOSABLE-20261104' -or $vm.State -ne 'Running'){throw 'C2 identity/state mismatch'}
    Invoke-Command -VMId $id -Credential $cred -ScriptBlock {
        $ErrorActionPreference='Stop'
        $dir='C:\LAB_ONLY\C2-25H2-SIGNED-20261104'
        $tool='C:\LAB_ONLY\C2-signing-tools-20261104\signtool.exe'
        $expected=@{
            'KermariaVpnLabDataTrial.inf'='1A9D9C37F60D5677C9468BF9AC6E0117EEF9E7FD25528BEA2FE23D05279EADE1'
            'KermariaVpnLabDataTrial.sys'='99BA3F191D22E902A649D56FBB47F3EB6626CA6337A6B91FEC60513BCC97E267'
            'kermariavpnlabdatatrial.cat'='E7A83173537EB74CCB2C71E39176A763E6E0F63A9512F4C58B5ECDE15577EF3B'
        }
        if((Get-FileHash -LiteralPath $tool -Algorithm SHA256).Hash -ne '010B6A17FD7803E3FC74AF1F2E89BBD2BD225AAB5F3368F4ED7D7EA4A09EB287'){throw 'SignTool hash mismatch'}
        foreach($name in $expected.Keys){if((Get-FileHash -LiteralPath (Join-Path $dir $name) -Algorithm SHA256).Hash -ne $expected[$name]){throw "Package mismatch: $name"}}
        $cat=Join-Path $dir 'kermariavpnlabdatatrial.cat'
        $checks=@()
        $ErrorActionPreference='Continue'
        foreach($policy in @('/pa','/kp')){
            foreach($name in @('kermariavpnlabdatatrial.cat','KermariaVpnLabDataTrial.inf','KermariaVpnLabDataTrial.sys')){
                $path=Join-Path $dir $name
                $args=if($name -eq 'kermariavpnlabdatatrial.cat'){@('verify','/v',$policy,$path)}else{@('verify','/v',$policy,'/c',$cat,$path)}
                $output=(& $tool @args 2>&1 | Out-String)
                $checks += [pscustomobject]@{Policy=$policy;File=$name;ExitCode=$LASTEXITCODE;Output=$output}
            }
        }
        $ErrorActionPreference='Stop'
        $signature=Get-AuthenticodeSignature -LiteralPath $cat
        $thumb='2703A88BAE3B08D14161EF48D818B35186D0630B'
        $stores=foreach($store in @('Cert:\LocalMachine\Root','Cert:\LocalMachine\TrustedPublisher')){[pscustomobject]@{Store=$store;Present=(@(Get-ChildItem $store | Where-Object Thumbprint -eq $thumb).Count -eq 1)}}
        [pscustomobject]@{Utc=[DateTime]::UtcNow.ToString('o');Computer=$env:COMPUTERNAME;CatalogAuthenticode=$signature.Status.ToString();CatalogSigner=if($signature.SignerCertificate){$signature.SignerCertificate.Thumbprint}else{$null};Stores=$stores;Checks=$checks;DriverInstallAttempted=$false}
    }
}
$result | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $PSScriptRoot 'c2-signtool-verification.json') -Encoding utf8
$result | Select-Object CatalogAuthenticode,CatalogSigner,Stores,@{N='Codes';E={@($_.Checks | Select-Object Policy,File,ExitCode)}} | ConvertTo-Json -Depth 6
