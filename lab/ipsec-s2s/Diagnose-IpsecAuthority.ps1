[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
if ($env:COMPUTERNAME -cne 'KERMARIA-SRV-01') { throw 'WRONG_HYPERV_HOST' }
$root='F:\KermariaVPN\VM\IPSEC-S2S-20261202'
$vm=Get-VM -Id '85e509cf-fc64-42de-92bd-f7aa3da20516'
if ($vm.Name -cne 'KVP-IPSEC-S2S-WINDOWS' -or $vm.State -ne 'Running') { throw 'VM_SCOPE_MISMATCH' }
$credential=Import-Clixml -LiteralPath (Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'KermariaQualification-IPsec-S2S\Server.cred.xml')
$result=Invoke-Command -VMId $vm.Id -Credential $credential -ScriptBlock {
    $ErrorActionPreference='Stop'
    Add-Type -AssemblyName System.Security
    $release='C:\Program Files\Kermaria VPN\Server'
    $manifest=[IO.File]::ReadAllBytes((Join-Path $release 'manifest.json'))
    $signature=[IO.File]::ReadAllBytes((Join-Path $release 'manifest.p7s'))
    $cms=[Security.Cryptography.Pkcs.SignedCms]::new([Security.Cryptography.Pkcs.ContentInfo]::new($manifest),$true)
    $cms.Decode($signature);$cms.CheckSignature($true)
    if ($cms.SignerInfos.Count -ne 1) { throw 'SIGNER_COUNT_MISMATCH' }
    $cert=$cms.SignerInfos[0].Certificate
    $chain=[Security.Cryptography.X509Certificates.X509Chain]::new()
    $chain.ChainPolicy.RevocationMode=[Security.Cryptography.X509Certificates.X509RevocationMode]::Online
    $chain.ChainPolicy.RevocationFlag=[Security.Cryptography.X509Certificates.X509RevocationFlag]::ExcludeRoot
    $chain.ChainPolicy.UrlRetrievalTimeout=[TimeSpan]::FromSeconds(5)
    $chain.ChainPolicy.ApplicationPolicy.Add([Security.Cryptography.Oid]::new('1.3.6.1.5.5.7.3.3'))
    $chainValid=$chain.Build($cert)
    $doc=[Text.Encoding]::UTF8.GetString($manifest)|ConvertFrom-Json
    $entry=@($doc.files|Where-Object path -ceq 'engine/kvp-commercial-authority.exe')
    $exe=Join-Path $release 'engine\kvp-commercial-authority.exe'
    $signatureStatus=if(Test-Path -LiteralPath $exe){(Get-AuthenticodeSignature -LiteralPath $exe).Status.ToString()}else{'Missing'}
    [pscustomobject]@{cmsSignatureValid=$true;chainValid=$chainValid;chainStatus=@($chain.ChainStatus|ForEach-Object {$_.Status.ToString()});distributionPoints=@($cert.Extensions|Where-Object {$_.Oid.Value -eq '2.5.29.31'}|ForEach-Object {$_.Format($false)});manifestEntries=$entry.Count;authorityExists=(Test-Path -LiteralPath $exe);authorityHashMatches=($entry.Count -eq 1 -and (Get-FileHash -LiteralPath $exe).Hash -ieq $entry[0].sha256);authoritySignature=$signatureStatus;utc=[datetime]::UtcNow.ToString('o')}
}
$result|ConvertTo-Json -Depth 5|Set-Content -LiteralPath (Join-Path $root 'windows-authority-diagnostic.json') -Encoding UTF8
