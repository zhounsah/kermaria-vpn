$ErrorActionPreference='Stop'
$base=$PSScriptRoot
$preparePath=Join-Path (Join-Path $base '..\..\..') 'windows\client\Kermaria.Agent\Prepare-PilotProfile-LAB.ps1'
$prepareBytes=[IO.File]::ReadAllBytes((Resolve-Path $preparePath))
$prepareHash=(Get-FileHash -LiteralPath $preparePath -Algorithm SHA256).Hash
$roles=@(
    [pscustomobject]@{Role='QUAL';VmId=[guid]'40900de7-8bf6-434e-8575-e626c52ecd14';VmName='KVP-P10-NDIS-QUAL-01';Guest='KVP-P10-NDISQ1';Cred='KVPNDISQual.cred.xml';Mac='C6-6D-DD-FE-5A-FB';Instance='ROOT\DEVGEN\{E1990899-7114-4F41-849B-3DEDF0E56199}';SysHash='178BFB042BEDAF3BC8A8947DDFAC767A264BE54FAB8B73A68FB0E4CC683C5D7E'},
    [pscustomobject]@{Role='C2';VmId=[guid]'69cc8775-23ae-4651-90e7-1804cf8ad68b';VmName='KVP-P10D-C2-DISPOSABLE-20261104';Guest='KVP-P10D-C2';Cred='KVPC2Disposable.cred.xml';Mac='BA-E8-34-21-9C-57';Instance='ROOT\DEVGEN\{7BE5C70E-7AA8-C14A-B9DF-FED88F087314}';SysHash='99BA3F191D22E902A649D56FBB47F3EB6626CA6337A6B91FEC60513BCC97E267'}
)
$results=@(foreach($role in $roles){
    $source=Join-Path $base ('profile-'+$role.Role+'.json')
    $jsonBytes=[IO.File]::ReadAllBytes((Resolve-Path $source))
    $jsonHash=(Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash
    $cred=Import-Clixml -LiteralPath (Join-Path $env:LOCALAPPDATA ('KermariaVPN\'+$role.Cred))
    Invoke-Command -ComputerName 'KERMARIA-SRV-01.home.bzh' -ArgumentList $cred,$role,$jsonBytes,$jsonHash,$prepareBytes,$prepareHash -ScriptBlock {
        param($cred,$role,$jsonBytes,$jsonHash,$prepareBytes,$prepareHash)
        $vm=Get-VM -Id $role.VmId
        if($vm.Name -ne $role.VmName -or $vm.State -ne 'Running'){throw 'Lab VM identity mismatch'}
        $nics=@(Get-VMNetworkAdapter -VM $vm)
        $expectedSwitch=if($role.Role -eq 'C2'){[guid]'f0e42b40-096d-4807-aa63-e3dc077f5a96'}else{[guid]'b1d46dbf-e293-474a-a455-07abfa885d3d'}
        if(@($nics|Where-Object SwitchId -eq $expectedSwitch).Count -ne 1){throw 'Lab private switch mismatch'}
        Invoke-Command -VMId $vm.Id -Credential $cred -ArgumentList $role,$jsonBytes,$jsonHash,$prepareBytes,$prepareHash -ScriptBlock {
            param($role,$jsonBytes,$jsonHash,$prepareBytes,$prepareHash)
            $ErrorActionPreference='Stop'
            if($env:COMPUTERNAME -ne $role.Guest){throw 'Guest identity mismatch'}
            $pnp=Get-PnpDevice -InstanceId $role.Instance
            $adapter=Get-NetAdapter|Where-Object MacAddress -eq $role.Mac
            $driver=Get-CimInstance Win32_SystemDriver -Filter "Name='KermariaVpnLab'"
            $service=Get-CimInstance Win32_Service -Filter "Name='KermariaVpnLabAgent'"
            if($pnp.Status -ne 'OK' -or @($adapter).Count -ne 1 -or $driver.State -ne 'Running' -or $service.State -ne 'Stopped' -or (Get-FileHash -LiteralPath $driver.PathName -Algorithm SHA256).Hash -ne $role.SysHash){throw 'Driver/service preflight mismatch'}
            if(@(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue).Count){throw 'Default route present'}
            $root='C:\LAB_ONLY\KVP-AGENT-mvp-20261104-1615'
            $exe=Join-Path $root 'package\Kermaria.Agent.exe'
            if((Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash -ne 'BAF5EDF4F8B53D09AFCB58ABAA7A2EDE586E6C53E5B1E7DF822F26118AFC56C0'){throw 'Published agent hash mismatch'}
            $parent='C:\ProgramData\KermariaVPN'
            $parentExists=Test-Path -LiteralPath $parent
            if($parentExists){
                $existing=Get-Acl -LiteralPath $parent
                if($existing.Owner -notin @('BUILTIN\Administrators','BUILTIN\Administrateurs') -or -not $existing.AreAccessRulesProtected -or @(Get-ChildItem -LiteralPath $parent -Force).Count -ne 0){throw 'Profile parent existing state mismatch'}
            }
            $admins=[Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
            $system=[Security.Principal.SecurityIdentifier]::new('S-1-5-18')
            $acl=[Security.AccessControl.DirectorySecurity]::new()
            $acl.SetOwner($admins)
            $acl.SetAccessRuleProtection($true,$false)
            $inherit=[Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit'
            foreach($sid in @($admins,$system)){$acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid,'FullControl',$inherit,'None','Allow'))}
            if(-not $parentExists){[IO.Directory]::CreateDirectory($parent,$acl)|Out-Null}
            $prepGuest=Join-Path $root 'Prepare-PilotProfile-LAB.ps1'
            $sourceGuest=Join-Path $root 'profile-source.json'
            if((Test-Path $prepGuest) -or (Test-Path $sourceGuest)){throw 'Guest source already exists'}
            [IO.File]::WriteAllBytes($prepGuest,[byte[]]$prepareBytes)
            [IO.File]::WriteAllBytes($sourceGuest,[byte[]]$jsonBytes)
            if((Get-FileHash $prepGuest -Algorithm SHA256).Hash -ne $prepareHash -or (Get-FileHash $sourceGuest -Algorithm SHA256).Hash -ne $jsonHash){throw 'Transferred profile/script hash mismatch'}
            $target=Join-Path $parent 'MVP-20261104-1615'
            $output=@(& $prepGuest -SourceJson $sourceGuest -NewDirectory $target -ExpectedSha256 $jsonHash 2>&1)
            $profilePath=Join-Path $target 'profiles.json'
            if((Get-FileHash -LiteralPath $profilePath -Algorithm SHA256).Hash -ne $jsonHash){throw 'Provisioned profile hash mismatch'}
            $validation=@(& $exe --validate-pilot-profiles $profilePath 2>&1)
            $code=$LASTEXITCODE
            [pscustomobject]@{Utc=[DateTime]::UtcNow.ToString('o');Role=$role.Role;Guest=$env:COMPUTERNAME;ProfilePath=$profilePath;ProfileSHA256=$jsonHash;PrepareSHA256=$prepareHash;PrepareOutput=@($output);ValidationCode=$code;ValidationOutput=@($validation);ProfileAclProtected=(Get-Acl $profilePath).AreAccessRulesProtected;DirectoryAclProtected=(Get-Acl $target).AreAccessRulesProtected}
        }
    }
})
$results|ConvertTo-Json -Depth 7|Set-Content -LiteralPath (Join-Path $base 'profiles-provision-result.json') -Encoding utf8
$results|Select-Object Utc,Role,Guest,ProfilePath,ProfileSHA256,ValidationCode,ValidationOutput,ProfileAclProtected,DirectoryAclProtected|ConvertTo-Json -Depth 6
