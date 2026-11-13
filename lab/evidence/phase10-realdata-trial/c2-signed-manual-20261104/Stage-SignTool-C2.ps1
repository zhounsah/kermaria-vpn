$ErrorActionPreference='Stop'
$wdkCred=Import-Clixml 'C:\Users\zhounsah\AppData\Local\KermariaVPN\KVPBuild.cred.xml'
$expected='010B6A17FD7803E3FC74AF1F2E89BBD2BD225AAB5F3368F4ED7D7EA4A09EB287'
$wdkId=[guid]'e44d8b9f-0649-47e4-be63-065f9a761631'
$payload=Invoke-Command -ComputerName 'KERMARIA-SRV-01.home.bzh' -ArgumentList $wdkCred,$wdkId,$expected -ScriptBlock {
    param($wdkCred,$wdkId,$expected)
    $vm=Get-VM -Id $wdkId
    if($vm.Name -ne 'KVP-WDK-BUILD-LAB' -or $vm.State -ne 'Running'){throw 'WDK identity/state mismatch'}
    Invoke-Command -VMId $wdkId -Credential $wdkCred -ArgumentList $expected -ScriptBlock {
        param($expected)
        $path='D:\Program Files\Windows Kits\10\bin\10.0.26100.0\x64\signtool.exe'
        if((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ne $expected){throw 'SignTool hash mismatch'}
        if((Get-AuthenticodeSignature -LiteralPath $path).Status -ne 'Valid'){throw 'SignTool signature invalid'}
        [pscustomobject]@{SHA256=$expected;Base64=[Convert]::ToBase64String([IO.File]::ReadAllBytes($path))}
    }
}
$localDir='C:\Users\zhounsah\AppData\Local\KermariaVPN\BuildRuns\p10-realdata-trial-01\LAB_ONLY-signing-tools'
if(Test-Path -LiteralPath $localDir){throw 'Local tool directory already exists'}
New-Item -ItemType Directory -Path $localDir | Out-Null
$localPath=Join-Path $localDir 'signtool.exe'
[IO.File]::WriteAllBytes($localPath,[Convert]::FromBase64String($payload.Base64))
if((Get-FileHash -LiteralPath $localPath -Algorithm SHA256).Hash -ne $expected){throw 'RDC-07 SignTool hash mismatch'}
if((Get-AuthenticodeSignature -LiteralPath $localPath).Status -ne 'Valid'){throw 'RDC-07 SignTool signature invalid'}

$c2Cred=Import-Clixml 'C:\Users\zhounsah\AppData\Local\KermariaVPN\KVPC2Disposable.cred.xml'
$id=[guid]'69cc8775-23ae-4651-90e7-1804cf8ad68b'
$cp=[guid]'c64ff38c-d29f-41be-8496-582400930922'
$result=Invoke-Command -ComputerName 'KERMARIA-SRV-01.home.bzh' -ArgumentList $c2Cred,$id,$cp,$expected,$payload.Base64 -ScriptBlock {
    param($c2Cred,$id,$cp,$expected,$bytes)
    $vm=Get-VM -Id $id
    if($vm.Name -ne 'KVP-P10D-C2-DISPOSABLE-20261104' -or $vm.State -ne 'Running'){throw 'C2 identity/state mismatch'}
    if(-not(Get-VMSnapshot -VM $vm | Where-Object Id -eq $cp)){throw 'C2 checkpoint missing'}
    Invoke-Command -VMId $id -Credential $c2Cred -ArgumentList $expected,$bytes -ScriptBlock {
        param($expected,$bytes)
        $dir='C:\LAB_ONLY\C2-signing-tools-20261104'
        if(Test-Path -LiteralPath $dir){throw 'C2 tool directory already exists'}
        New-Item -ItemType Directory -Path $dir | Out-Null
        $path=Join-Path $dir 'signtool.exe'
        [IO.File]::WriteAllBytes($path,[Convert]::FromBase64String($bytes))
        $hash=(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
        $sig=(Get-AuthenticodeSignature -LiteralPath $path).Status.ToString()
        if($hash -ne $expected -or $sig -ne 'Valid'){throw 'C2 SignTool mismatch'}
        [pscustomobject]@{Utc=[DateTime]::UtcNow.ToString('o');Computer=$env:COMPUTERNAME;Path=$path;Length=(Get-Item -LiteralPath $path).Length;SHA256=$hash;Authenticode=$sig}
    }
}
$result | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $PSScriptRoot 'c2-signtool-stage.json') -Encoding utf8
$result | ConvertTo-Json -Depth 4
