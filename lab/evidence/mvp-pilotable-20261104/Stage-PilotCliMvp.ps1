$ErrorActionPreference='Stop'
$base=$PSScriptRoot
$manifest=Get-Content -LiteralPath (Join-Path $base 'pilot-cli-package-mvp.json') -Raw|ConvertFrom-Json
$zip=Join-Path $env:LOCALAPPDATA 'KermariaVPN\BuildRuns\mvp-pilot-20261104\pilot-cli-mvp-20261104-1615.zip'
if((Get-FileHash $zip -Algorithm SHA256).Hash -ne $manifest.ArchiveHash){throw 'CLI archive hash mismatch'}
$roles=@(
    [pscustomobject]@{Role='QUAL';VmId=[guid]'40900de7-8bf6-434e-8575-e626c52ecd14';VmName='KVP-P10-NDIS-QUAL-01';Guest='KVP-P10-NDISQ1';Cred='KVPNDISQual.cred.xml';Switch=[guid]'b1d46dbf-e293-474a-a455-07abfa885d3d';UserSid='S-1-5-21-970465483-1468859008-545827334-500'},
    [pscustomobject]@{Role='C2';VmId=[guid]'69cc8775-23ae-4651-90e7-1804cf8ad68b';VmName='KVP-P10D-C2-DISPOSABLE-20261104';Guest='KVP-P10D-C2';Cred='KVPC2Disposable.cred.xml';Switch=[guid]'f0e42b40-096d-4807-aa63-e3dc077f5a96';UserSid='S-1-5-21-67227021-2980848525-1770505443-1001'}
)
$hostSession=New-PSSession -ComputerName 'KERMARIA-SRV-01.home.bzh'
try {
    $result=@(foreach($role in $roles){
        $stage="F:\KVP-PILOTCLI-mvp-20261104-1615-$($role.Role)-STAGE"
        $guest='C:\LAB_ONLY\KVP-PILOTCLI-mvp-20261104-1615'
        $cred=Import-Clixml -LiteralPath (Join-Path $env:LOCALAPPDATA ('KermariaVPN\'+$role.Cred))
        Invoke-Command -Session $hostSession -ArgumentList $role,$stage -ScriptBlock {
            param($role,$stage)
            $vm=Get-VM -Id $role.VmId
            if($vm.Name -ne $role.VmName -or $vm.State -ne 'Running' -or @((Get-VMNetworkAdapter -VM $vm)|Where-Object SwitchId -eq $role.Switch).Count -ne 1){throw 'Host VM mismatch'}
            if(Test-Path $stage){if(@(Get-ChildItem -LiteralPath $stage -Force).Count){throw 'Host stage already populated'}}
            else{[IO.Directory]::CreateDirectory($stage)|Out-Null}
        }
        Copy-Item -LiteralPath $zip -Destination ([IO.Path]::Combine($stage,'pilot-cli.zip')) -ToSession $hostSession -ErrorAction Stop
        Invoke-Command -Session $hostSession -ArgumentList $role,$stage,$guest,$cred,$manifest -ScriptBlock {
            param($role,$stage,$guest,$cred,$manifest)
            if((Get-FileHash (Join-Path $stage 'pilot-cli.zip') -Algorithm SHA256).Hash -ne $manifest.ArchiveHash){throw 'Host archive mismatch'}
            $session=New-PSSession -VMId $role.VmId -Credential $cred
            try {
                Invoke-Command -Session $session -ArgumentList $role,$guest -ScriptBlock {
                    param($role,$guest)
                    if($env:COMPUTERNAME -ne $role.Guest -or (Get-Service KermariaVpnLabAgent).Status -ne 'Running' -or (Test-Path $guest)){throw 'Guest/service/stage mismatch'}
                    $admins=[Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
                    $system=[Security.Principal.SecurityIdentifier]::new('S-1-5-18')
                    $user=[Security.Principal.SecurityIdentifier]::new($role.UserSid)
                    $acl=[Security.AccessControl.DirectorySecurity]::new()
                    $acl.SetOwner($admins)
                    $acl.SetAccessRuleProtection($true,$false)
                    $inherit=[Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit'
                    foreach($sid in @($admins,$system)){$acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid,'FullControl',$inherit,'None','Allow'))}
                    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($user,'ReadAndExecute',$inherit,'None','Allow'))
                    [IO.Directory]::CreateDirectory($guest,$acl)|Out-Null
                }
                Copy-Item -LiteralPath (Join-Path $stage 'pilot-cli.zip') -Destination (Join-Path $guest 'pilot-cli.zip') -ToSession $session -ErrorAction Stop
                Invoke-Command -Session $session -ArgumentList $role,$guest,$manifest -ScriptBlock {
                    param($role,$guest,$manifest)
                    if((Get-FileHash (Join-Path $guest 'pilot-cli.zip') -Algorithm SHA256).Hash -ne $manifest.ArchiveHash){throw 'Guest archive mismatch'}
                    $package=Join-Path $guest 'package'
                    [IO.Directory]::CreateDirectory($package)|Out-Null
                    Expand-Archive -LiteralPath (Join-Path $guest 'pilot-cli.zip') -DestinationPath $package -ErrorAction Stop
                    if(@(Get-ChildItem $package -File).Count -ne $manifest.FileCount){throw 'CLI file count mismatch'}
                    foreach($row in $manifest.Files){$p=Join-Path $package $row.name;if((Get-Item $p).Length -ne $row.bytes -or (Get-FileHash $p -Algorithm SHA256).Hash -ne $row.sha256){throw "CLI file mismatch: $($row.name)"}}
                    [pscustomobject]@{Utc=[DateTime]::UtcNow.ToString('o');Role=$role.Role;Guest=$env:COMPUTERNAME;Package=$package;FilesVerified=$manifest.FileCount;ExeHash=(Get-FileHash (Join-Path $package 'Kermaria.PilotCli.Lab.exe') -Algorithm SHA256).Hash;StageAclProtected=(Get-Acl $guest).AreAccessRulesProtected;UserSid=$role.UserSid;ServiceState=(Get-Service KermariaVpnLabAgent).Status.ToString()}
                }
            }finally{Remove-PSSession $session}
        }
    })
    $result|ConvertTo-Json -Depth 6|Set-Content -LiteralPath (Join-Path $base 'pilot-cli-stage-mvp.json') -Encoding utf8
    $result|Select-Object Utc,Role,Guest,FilesVerified,ExeHash,StageAclProtected,UserSid,ServiceState|ConvertTo-Json -Depth 4
}finally{Remove-PSSession $hostSession}
