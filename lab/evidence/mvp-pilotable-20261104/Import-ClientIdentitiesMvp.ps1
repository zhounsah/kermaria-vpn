$ErrorActionPreference='Stop'
$fixture=Join-Path $env:LOCALAPPDATA 'KermariaVPN\Phase10PolicySigning\mvp-20261104-1615'
$roles=@(
    [pscustomobject]@{Role='QUAL';VmId=[guid]'40900de7-8bf6-434e-8575-e626c52ecd14';Guest='KVP-P10-NDISQ1';Cert='clientA';Cred='KVPNDISQual.cred.xml';CertHash='183C26E5607B83E71C76D1A11075B3D3C3565E93F60784A55D441F909593C00E'},
    [pscustomobject]@{Role='C2';VmId=[guid]'69cc8775-23ae-4651-90e7-1804cf8ad68b';Guest='KVP-P10D-C2';Cert='clientB';Cred='KVPC2Disposable.cred.xml';CertHash='1BFB7CC9272724AC50E3D76AD72DE947D62245D59F8F0E73DF66FB1496286619'}
)
$caHash='3E1E34B175B59A101381618DC008C9EB39404A38F18CE64594DF0A33D9688A70'
$results=foreach($role in $roles){
    $secret=Import-Clixml -LiteralPath (Join-Path $fixture "$($role.Cert).pfx.pass.xml")
    if($secret -isnot [securestring]){throw 'DPAPI password type mismatch'}
    $credential=Import-Clixml -LiteralPath (Join-Path $env:LOCALAPPDATA "KermariaVPN\$($role.Cred)")
    try {
        Invoke-Command -ComputerName 'KERMARIA-SRV-01.home.bzh' -ArgumentList $role,$credential,$secret,$caHash -ScriptBlock {
            param($role,$credential,$secret,$caHash)
            $vm=Get-VM -Id $role.VmId
            if($vm.State -ne 'Running'){throw 'VM state mismatch'}
            Invoke-Command -VMId $vm.Id -Credential $credential -ArgumentList $role,$secret,$caHash -ScriptBlock {
                param($role,$secret,$caHash)
                $ErrorActionPreference='Stop'
                if($env:COMPUTERNAME -ne $role.Guest){throw 'Guest identity mismatch'}
                if($secret -isnot [securestring]){throw 'PFX password transport type mismatch'}
                $dir='C:\LAB_ONLY\KVP-AGENT-mvp-20261104-1615\identity'
                $ca=Join-Path $dir 'ca.der'
                $client=Join-Path $dir "$($role.Cert).der"
                $pfx=Join-Path $dir "$($role.Cert).pfx"
                if((Get-FileHash $ca -Algorithm SHA256).Hash -ne $caHash -or (Get-FileHash $client -Algorithm SHA256).Hash -ne $role.CertHash){throw 'Identity file hash mismatch'}
                $caObj=[Security.Cryptography.X509Certificates.X509Certificate2]::new($ca)
                $clientObj=[Security.Cryptography.X509Certificates.X509Certificate2]::new($client)
                if(@(Get-ChildItem Cert:\LocalMachine\Root | Where-Object Thumbprint -eq $caObj.Thumbprint).Count -or @(Get-ChildItem Cert:\LocalMachine\My | Where-Object Thumbprint -eq $clientObj.Thumbprint).Count){throw 'Identity already installed'}
                $importCA=Import-Certificate -FilePath $ca -CertStoreLocation Cert:\LocalMachine\Root -ErrorAction Stop
                $importClient=Import-PfxCertificate -FilePath $pfx -CertStoreLocation Cert:\LocalMachine\My -Password $secret -ErrorAction Stop
                $installedCA=Get-Item "Cert:\LocalMachine\Root\$($caObj.Thumbprint)"
                $installedClient=Get-Item "Cert:\LocalMachine\My\$($clientObj.Thumbprint)"
                $sha=[Security.Cryptography.SHA256]::Create()
                try{$caRawHash=[BitConverter]::ToString($sha.ComputeHash($installedCA.RawData)).Replace('-','');$clientRawHash=[BitConverter]::ToString($sha.ComputeHash($installedClient.RawData)).Replace('-','')}finally{$sha.Dispose()}
                if($caRawHash -ne $caHash -or $clientRawHash -ne $role.CertHash -or -not $installedClient.HasPrivateKey){throw 'Installed identity mismatch'}
                [pscustomobject]@{Utc=[DateTime]::UtcNow.ToString('o');Role=$role.Role;Guest=$env:COMPUTERNAME;CAThumbprint=$installedCA.Thumbprint;CA_SHA256=$caRawHash;ClientThumbprint=$installedClient.Thumbprint;Client_SHA256=$clientRawHash;ClientHasPrivateKey=$installedClient.HasPrivateKey;ClientNotAfter=$installedClient.NotAfter.ToUniversalTime().ToString('o');RootImportCount=@($importCA).Count;PfxImportCount=@($importClient).Count}
            }
        }
    } finally {$secret=$null}
}
$results|ConvertTo-Json -Depth 5|Set-Content -LiteralPath (Join-Path $PSScriptRoot 'client-identities-import-mvp.json') -Encoding utf8
$results|ConvertTo-Json -Depth 5
