$ErrorActionPreference='Stop'
$base=$PSScriptRoot
$source=Join-Path $base 'profile-C2.json'
$bytes=[IO.File]::ReadAllBytes((Resolve-Path $source))
$hash=(Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash
$cred=Import-Clixml -LiteralPath (Join-Path $env:LOCALAPPDATA 'KermariaVPN\KVPC2Disposable.cred.xml')
$result=Invoke-Command -ComputerName 'KERMARIA-SRV-01.home.bzh' -ArgumentList $cred,$bytes,$hash -ScriptBlock {
    param($cred,$bytes,$hash)
    $vm=Get-VM -Id ([guid]'69cc8775-23ae-4651-90e7-1804cf8ad68b')
    $checkpoint=@(Get-VMSnapshot -VM $vm|Where-Object Id -eq ([guid]'c64ff38c-d29f-41be-8496-582400930922'))
    $nics=@(Get-VMNetworkAdapter -VM $vm)
    if($vm.Name -ne 'KVP-P10D-C2-DISPOSABLE-20261104' -or $vm.State -ne 'Running' -or $checkpoint.Count -ne 1 -or $nics.Count -ne 1 -or $nics[0].SwitchId -ne ([guid]'f0e42b40-096d-4807-aa63-e3dc077f5a96')){throw 'C2 VM/rollback/isolation mismatch'}
    Invoke-Command -VMId $vm.Id -Credential $cred -ArgumentList $bytes,$hash -ScriptBlock {
        param($bytes,$hash)
        $ErrorActionPreference='Stop'
        if($env:COMPUTERNAME -ne 'KVP-P10D-C2' -or (Get-ExecutionPolicy).ToString() -ne 'AllSigned'){throw 'C2 guest/policy mismatch'}
        $root='C:\LAB_ONLY\KVP-AGENT-mvp-20261104-1615'
        $script=Join-Path $root 'Prepare-PilotProfile-LAB-UTF8BOM-SIGNED.ps1'
        $sourceGuest=Join-Path $root 'profile-source.json'
        $exe=Join-Path $root 'package\Kermaria.Agent.exe'
        $target='C:\ProgramData\KermariaVPN\MVP-20261104-1615'
        $parent='C:\ProgramData\KermariaVPN'
        if((Test-Path $sourceGuest) -or (Test-Path $target)){throw 'C2 profile source/target already exists'}
        $sig=Get-AuthenticodeSignature -LiteralPath $script
        if($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Thumbprint -ne 'EF46841B44C23B4A01BE6A94C101141CA9121743' -or (Get-FileHash $script -Algorithm SHA256).Hash -ne '0C69243317DC9DBEB4F455C0ECE1EF4682A6EC0EE7AF91AE4498F0251A5BE415'){throw 'Signed preparer mismatch'}
        $pnp=Get-PnpDevice -InstanceId 'ROOT\DEVGEN\{7BE5C70E-7AA8-C14A-B9DF-FED88F087314}'
        $driver=Get-CimInstance Win32_SystemDriver -Filter "Name='KermariaVpnLab'"
        $service=Get-CimInstance Win32_Service -Filter "Name='KermariaVpnLabAgent'"
        if($pnp.Status -ne 'OK' -or $driver.State -ne 'Running' -or $service.State -ne 'Stopped' -or (Get-FileHash $driver.PathName -Algorithm SHA256).Hash -ne '99BA3F191D22E902A649D56FBB47F3EB6626CA6337A6B91FEC60513BCC97E267' -or (Get-FileHash $exe -Algorithm SHA256).Hash -ne 'BAF5EDF4F8B53D09AFCB58ABAA7A2EDE586E6C53E5B1E7DF822F26118AFC56C0'){throw 'C2 driver/service/agent mismatch'}
        if(@(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue).Count){throw 'Default route present'}
        if(Test-Path $parent){throw 'C2 protected parent already exists'}
        $admins=[Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
        $system=[Security.Principal.SecurityIdentifier]::new('S-1-5-18')
        $acl=[Security.AccessControl.DirectorySecurity]::new()
        $acl.SetOwner($admins)
        $acl.SetAccessRuleProtection($true,$false)
        $inherit=[Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit'
        foreach($sid in @($admins,$system)){$acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid,'FullControl',$inherit,'None','Allow'))}
        [IO.Directory]::CreateDirectory($parent,$acl)|Out-Null
        [IO.File]::WriteAllBytes($sourceGuest,[byte[]]$bytes)
        if((Get-FileHash $sourceGuest -Algorithm SHA256).Hash -ne $hash){throw 'Transferred profile hash mismatch'}
        $output=@(& $script -SourceJson $sourceGuest -NewDirectory $target -ExpectedSha256 $hash 2>&1)
        $profilePath=Join-Path $target 'profiles.json'
        if((Get-FileHash $profilePath -Algorithm SHA256).Hash -ne $hash){throw 'Provisioned profile hash mismatch'}
        $validation=@(& $exe --validate-pilot-profiles $profilePath 2>&1)
        [pscustomobject]@{Utc=[DateTime]::UtcNow.ToString('o');Guest=$env:COMPUTERNAME;ProfilePath=$profilePath;ProfileHash=$hash;PrepareHash=(Get-FileHash $script -Algorithm SHA256).Hash;Signature=$sig.Status.ToString();PrepareOutput=@($output);ValidationCode=$LASTEXITCODE;ValidationOutput=@($validation);ParentAclProtected=(Get-Acl $parent).AreAccessRulesProtected;DirectoryAclProtected=(Get-Acl $target).AreAccessRulesProtected;DefaultRouteCount=@(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue).Count}
    }
}
$result|ConvertTo-Json -Depth 6|Set-Content -LiteralPath (Join-Path $base 'c2-profile-signed-result.json') -Encoding utf8
$result|Select-Object Utc,Guest,ProfileHash,Signature,ValidationCode,ValidationOutput,ParentAclProtected,DirectoryAclProtected,DefaultRouteCount|ConvertTo-Json -Depth 5
