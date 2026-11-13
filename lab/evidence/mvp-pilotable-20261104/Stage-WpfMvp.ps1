param([Parameter(Mandatory=$true)][ValidateSet('QUAL','C2')][string]$Role)
$ErrorActionPreference='Stop'
$manifest=Get-Content -LiteralPath (Join-Path $PSScriptRoot 'wpf-package-mvp.json') -Raw|ConvertFrom-Json
$zip=Join-Path $env:LOCALAPPDATA 'KermariaVPN\BuildRuns\mvp-pilot-20261104\wpf-mvp-20261104-1615.zip'
if((Get-FileHash $zip -Algorithm SHA256).Hash -ne $manifest.ArchiveHash){throw 'WPF archive mismatch'}
$cfg=if($Role -eq 'QUAL'){
    [pscustomobject]@{VmId=[guid]'40900de7-8bf6-434e-8575-e626c52ecd14';VmName='KVP-P10-NDIS-QUAL-01';Guest='KVP-P10-NDISQ1';Cred='KVPNDISQual.cred.xml';Switch=[guid]'b1d46dbf-e293-474a-a455-07abfa885d3d';UserSid='S-1-5-21-970465483-1468859008-545827334-500'}
}else{
    [pscustomobject]@{VmId=[guid]'69cc8775-23ae-4651-90e7-1804cf8ad68b';VmName='KVP-P10D-C2-DISPOSABLE-20261104';Guest='KVP-P10D-C2';Cred='KVPC2Disposable.cred.xml';Switch=[guid]'f0e42b40-096d-4807-aa63-e3dc077f5a96';UserSid='S-1-5-21-67227021-2980848525-1770505443-1001'}
}
$stage="F:\KVP-WPF-mvp-20261104-1615-$Role-STAGE"
$guest='C:\LAB_ONLY\KVP-WPF-mvp-20261104-1615'
$cred=Import-Clixml -LiteralPath (Join-Path $env:LOCALAPPDATA ('KermariaVPN\'+$cfg.Cred))
$hostSession=New-PSSession -ComputerName 'KERMARIA-SRV-01.home.bzh'
try {
    Invoke-Command -Session $hostSession -ArgumentList $cfg,$stage -ScriptBlock {
        param($cfg,$stage)
        $vm=Get-VM -Id $cfg.VmId
        if($vm.Name -ne $cfg.VmName -or $vm.State -ne 'Running' -or @((Get-VMNetworkAdapter -VM $vm)|Where-Object SwitchId -eq $cfg.Switch).Count -ne 1 -or (Test-Path $stage)){throw 'VM/stage mismatch'}
        [IO.Directory]::CreateDirectory($stage)|Out-Null
    }
    Copy-Item -LiteralPath $zip -Destination ([IO.Path]::Combine($stage,'wpf.zip')) -ToSession $hostSession -ErrorAction Stop
    $result=Invoke-Command -Session $hostSession -ArgumentList $cfg,$stage,$guest,$cred,$manifest,$Role -ScriptBlock {
        param($cfg,$stage,$guest,$cred,$manifest,$role)
        if((Get-FileHash (Join-Path $stage 'wpf.zip') -Algorithm SHA256).Hash -ne $manifest.ArchiveHash){throw 'Host WPF archive mismatch'}
        $vm=Get-VM -Id $cfg.VmId
        if($vm.Name -ne $cfg.VmName -or $vm.State -ne 'Running'){throw 'VM mismatch'}
        $session=New-PSSession -VMId $vm.Id -Credential $cred
        try {
            Invoke-Command -Session $session -ArgumentList $cfg,$guest -ScriptBlock {
                param($cfg,$guest)
                if($env:COMPUTERNAME -ne $cfg.Guest -or (Get-Service KermariaVpnLabAgent).Status -ne 'Running' -or (Test-Path $guest)){throw 'Guest/service/stage mismatch'}
                $admins=[Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
                $system=[Security.Principal.SecurityIdentifier]::new('S-1-5-18')
                $user=[Security.Principal.SecurityIdentifier]::new($cfg.UserSid)
                $acl=[Security.AccessControl.DirectorySecurity]::new()
                $acl.SetOwner($admins);$acl.SetAccessRuleProtection($true,$false)
                $inherit=[Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit'
                foreach($sid in @($admins,$system)){$acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid,'FullControl',$inherit,'None','Allow'))}
                $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($user,'ReadAndExecute',$inherit,'None','Allow'))
                [IO.Directory]::CreateDirectory($guest,$acl)|Out-Null
            }
            Copy-Item -LiteralPath (Join-Path $stage 'wpf.zip') -Destination (Join-Path $guest 'wpf.zip') -ToSession $session -ErrorAction Stop
            Invoke-Command -Session $session -ArgumentList $cfg,$guest,$manifest,$role -ScriptBlock {
                param($cfg,$guest,$manifest,$role)
                if((Get-FileHash (Join-Path $guest 'wpf.zip') -Algorithm SHA256).Hash -ne $manifest.ArchiveHash){throw 'Guest WPF archive mismatch'}
                $package=Join-Path $guest 'package'
                [IO.Directory]::CreateDirectory($package)|Out-Null
                Expand-Archive -LiteralPath (Join-Path $guest 'wpf.zip') -DestinationPath $package -ErrorAction Stop
                if(@(Get-ChildItem $package -File).Count -ne $manifest.FileCount){throw 'WPF file count mismatch'}
                foreach($row in $manifest.Files){$p=Join-Path $package $row.name;if((Get-Item $p).Length -ne $row.bytes -or (Get-FileHash $p -Algorithm SHA256).Hash -ne $row.sha256){throw "WPF file mismatch: $($row.name)"}}
                [pscustomobject]@{Utc=[DateTime]::UtcNow.ToString('o');Role=$role;Guest=$env:COMPUTERNAME;FilesVerified=$manifest.FileCount;ExeHash=(Get-FileHash (Join-Path $package 'Kermaria.Client.exe') -Algorithm SHA256).Hash;StageAclProtected=(Get-Acl $guest).AreAccessRulesProtected;ServiceState=(Get-Service KermariaVpnLabAgent).Status.ToString()}
            }
        }finally{Remove-PSSession $session}
    }
    $result|ConvertTo-Json -Depth 6|Set-Content -LiteralPath (Join-Path $PSScriptRoot "wpf-stage-$Role-mvp.json") -Encoding utf8
    $result|Select-Object Utc,Role,Guest,FilesVerified,ExeHash,StageAclProtected,ServiceState|ConvertTo-Json
}finally{Remove-PSSession $hostSession}
