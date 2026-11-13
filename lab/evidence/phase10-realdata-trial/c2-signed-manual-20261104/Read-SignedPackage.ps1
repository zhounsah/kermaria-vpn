$ErrorActionPreference = 'Stop'
$cred = Import-Clixml 'C:\Users\zhounsah\AppData\Local\KermariaVPN\KVPBuild.cred.xml'
$wdkId = [guid]'e44d8b9f-0649-47e4-be63-065f9a761631'
$outDir = $PSScriptRoot

$collected = Invoke-Command -ComputerName 'KERMARIA-SRV-01.home.bzh' -ArgumentList $cred,$wdkId -ScriptBlock {
    param($cred,$wdkId)
    $ErrorActionPreference = 'Stop'
    $vm = Get-VM -Id $wdkId
    if ($vm.Name -ne 'KVP-WDK-BUILD-LAB' -or $vm.State -ne 'Running') { throw 'WDK identity/state mismatch' }
    Invoke-Command -VMId $wdkId -Credential $cred -ScriptBlock {
        $ErrorActionPreference = 'Stop'
        $dir = 'C:\LAB_ONLY\C2-25H2-SIGNED'
        $tool = 'D:\Program Files\Windows Kits\10\bin\10.0.26100.0\x64\signtool.exe'
        $names = @('KermariaVpnLabDataTrial.inf','KermariaVpnLabDataTrial.sys','kermariavpnlabdatatrial.cat')
        if (-not (Test-Path -LiteralPath $tool -PathType Leaf)) { throw 'SignTool missing' }
        if (-not (Test-Path -LiteralPath $dir -PathType Container)) { throw 'Signed directory missing' }
        $actual = @(Get-ChildItem -LiteralPath $dir -File | Select-Object -ExpandProperty Name)
        if ($actual.Count -ne 3 -or @($actual | Where-Object { $_ -notin $names }).Count -ne 0) { throw 'Unexpected signed directory contents' }
        $files = foreach ($name in $names) {
            $file = Join-Path $dir $name
            $item = Get-Item -LiteralPath $file
            if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw "Reparse point: $name" }
            [pscustomobject]@{Name=$name;Length=$item.Length;SHA256=(Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash;Authenticode=(Get-AuthenticodeSignature -LiteralPath $file).Status.ToString()}
        }
        $expectedInf='1A9D9C37F60D5677C9468BF9AC6E0117EEF9E7FD25528BEA2FE23D05279EADE1'
        $expectedSys='99BA3F191D22E902A649D56FBB47F3EB6626CA6337A6B91FEC60513BCC97E267'
        if (($files | Where-Object Name -eq 'KermariaVpnLabDataTrial.inf').SHA256 -ne $expectedInf -or
            ($files | Where-Object Name -eq 'KermariaVpnLabDataTrial.sys').SHA256 -ne $expectedSys) { throw 'INF/SYS provenance mismatch' }
        $cat = Join-Path $dir 'kermariavpnlabdatatrial.cat'
        $signature = Get-AuthenticodeSignature -LiteralPath $cat
        $signer = $signature.SignerCertificate
        if (-not $signer -or $signer.Thumbprint -ne '2703A88BAE3B08D14161EF48D818B35186D0630B') { throw 'CAT signer mismatch' }
        $checks = @()
        $ErrorActionPreference = 'Continue'
        foreach ($policy in @('/pa','/kp')) {
            foreach ($name in @('kermariavpnlabdatatrial.cat','KermariaVpnLabDataTrial.inf','KermariaVpnLabDataTrial.sys')) {
                $path = Join-Path $dir $name
                $args = if ($name -eq 'kermariavpnlabdatatrial.cat') { @('verify','/v',$policy,$path) } else { @('verify','/v',$policy,'/c',$cat,$path) }
                $output = (& $tool @args 2>&1 | Out-String)
                $checks += [pscustomobject]@{Policy=$policy;File=$name;ExitCode=$LASTEXITCODE;Output=$output}
            }
        }
        $ErrorActionPreference = 'Stop'
        [pscustomobject]@{
            Utc=[DateTime]::UtcNow.ToString('o');Computer=$env:COMPUTERNAME;Directory=$dir;SignTool=$tool;Files=$files;
            CatalogStatus=$signature.Status.ToString();CatalogStatusMessage=$signature.StatusMessage;
            SignerThumbprint=$signer.Thumbprint;SignerSubject=$signer.Subject;SignerIssuer=$signer.Issuer;
            SignerNotBefore=$signer.NotBefore.ToString('o');SignerNotAfter=$signer.NotAfter.ToString('o');
            PublicCertificateBase64=[Convert]::ToBase64String($signer.RawData);Checks=$checks
        }
    }
}

$publicBytes=[Convert]::FromBase64String($collected.PublicCertificateBase64)
$publicPath=Join-Path $outDir 'C2-LAB-signing-public.cer'
if (Test-Path -LiteralPath $publicPath) { throw 'Public certificate evidence already exists' }
[IO.File]::WriteAllBytes($publicPath,$publicBytes)
$collected.PSObject.Properties.Remove('PublicCertificateBase64')
$collected | Add-Member -NotePropertyName PublicCertificateSHA256 -NotePropertyValue (Get-FileHash -LiteralPath $publicPath -Algorithm SHA256).Hash
$collected | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $outDir 'signed-package-readonly.json') -Encoding utf8
$collected | Select-Object Utc,Directory,CatalogStatus,SignerThumbprint,PublicCertificateSHA256,Files,@{N='VerifyCodes';E={@($_.Checks | Select-Object Policy,File,ExitCode)}} | ConvertTo-Json -Depth 5
