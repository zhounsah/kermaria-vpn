$ErrorActionPreference='Stop'
$source=Join-Path $env:LOCALAPPDATA 'KermariaVPN\BuildRuns\mvp-pilot-20261104\cli-publish-scm-identity'
$names=@('Kermaria.PilotCli.Lab.exe','Kermaria.PilotCli.Lab.dll','Kermaria.PilotCli.Lab.pdb')
$rows=@(foreach($name in $names){$p=Join-Path $source $name;[pscustomobject]@{Name=$name;Bytes=(Get-Item $p).Length;SHA256=(Get-FileHash $p -Algorithm SHA256).Hash}})
$old=Get-Content -LiteralPath (Join-Path $PSScriptRoot 'pilot-cli-package-mvp.json') -Raw|ConvertFrom-Json
if($rows[0].SHA256 -ne '6A4592E05E244B2F80981FBFAB1516730EA8D5EFEAE8E28ABD6CD6BE18D03716'){throw 'New CLI exe hash mismatch'}
$cred=Import-Clixml -LiteralPath (Join-Path $env:LOCALAPPDATA 'KermariaVPN\KVPC2Disposable.cred.xml')
$stage='F:\KVP-PILOTCLI-SCM-IDENTITY-1709-C2-STAGE'
$oldGuest='C:\LAB_ONLY\KVP-PILOTCLI-mvp-20261104-1615\package'
$newGuest='C:\LAB_ONLY\KVP-PILOTCLI-mvp-20261104-1709\package'
$hostSession=New-PSSession -ComputerName 'KERMARIA-SRV-01.home.bzh'
try {
    Invoke-Command -Session $hostSession -ArgumentList $stage -ScriptBlock {param($stage)$vm=Get-VM -Id ([guid]'69cc8775-23ae-4651-90e7-1804cf8ad68b');if($vm.Name -ne 'KVP-P10D-C2-DISPOSABLE-20261104' -or $vm.State -ne 'Running' -or (Test-Path $stage)){throw 'VM/stage mismatch'}[IO.Directory]::CreateDirectory($stage)|Out-Null}
    foreach($row in $rows){Copy-Item -LiteralPath (Join-Path $source $row.Name) -Destination ([IO.Path]::Combine($stage,$row.Name)) -ToSession $hostSession -ErrorAction Stop}
    $result=Invoke-Command -Session $hostSession -ArgumentList $cred,$stage,$oldGuest,$newGuest,$rows,$old.Files -ScriptBlock {
        param($cred,$stage,$oldGuest,$newGuest,$rows,$oldFiles)
        foreach($row in $rows){if((Get-FileHash (Join-Path $stage $row.Name) -Algorithm SHA256).Hash -ne $row.SHA256){throw 'Host file mismatch'}}
        $vm=Get-VM -Id ([guid]'69cc8775-23ae-4651-90e7-1804cf8ad68b')
        if($vm.Name -ne 'KVP-P10D-C2-DISPOSABLE-20261104' -or @((Get-VMNetworkAdapter -VM $vm)|Where-Object SwitchId -eq ([guid]'f0e42b40-096d-4807-aa63-e3dc077f5a96')).Count -ne 1){throw 'VM isolation mismatch'}
        $session=New-PSSession -VMId $vm.Id -Credential $cred
        try {
            Invoke-Command -Session $session -ArgumentList $oldGuest,$newGuest,$oldFiles -ScriptBlock {
                param($oldGuest,$newGuest,$oldFiles)
                if($env:COMPUTERNAME -ne 'KVP-P10D-C2' -or (Get-Service KermariaVpnLabAgent).Status -ne 'Running' -or (Test-Path $newGuest)){throw 'Guest/service/target mismatch'}
                if(@(Get-ChildItem $oldGuest -File).Count -lt @($oldFiles).Count){throw 'Old package incomplete'}
                $admins=[Security.Principal.SecurityIdentifier]::new('S-1-5-32-544');$system=[Security.Principal.SecurityIdentifier]::new('S-1-5-18');$user=[Security.Principal.SecurityIdentifier]::new('S-1-5-21-67227021-2980848525-1770505443-1001')
                $acl=[Security.AccessControl.DirectorySecurity]::new();$acl.SetOwner($admins);$acl.SetAccessRuleProtection($true,$false)
                $inherit=[Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit'
                foreach($sid in @($admins,$system)){$acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid,'FullControl',$inherit,'None','Allow'))}
                $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($user,'ReadAndExecute',$inherit,'None','Allow'))
                $parent=Split-Path $newGuest -Parent
                [IO.Directory]::CreateDirectory($parent,$acl)|Out-Null
                [IO.Directory]::CreateDirectory($newGuest)|Out-Null
                Copy-Item -Path (Join-Path $oldGuest '*') -Destination $newGuest -Recurse -ErrorAction Stop
            }
            foreach($row in $rows){Copy-Item -LiteralPath (Join-Path $stage $row.Name) -Destination (Join-Path $newGuest $row.Name) -ToSession $session -Force -ErrorAction Stop}
            Invoke-Command -Session $session -ArgumentList $newGuest,$rows,$oldFiles -ScriptBlock {
                param($newGuest,$rows,$oldFiles)
                foreach($row in $rows){$p=Join-Path $newGuest $row.Name;if((Get-Item $p).Length -ne $row.Bytes -or (Get-FileHash $p -Algorithm SHA256).Hash -ne $row.SHA256){throw 'New CLI file mismatch'}}
                foreach($row in $oldFiles){if($row.name -in @($rows.Name)){continue};$p=Join-Path $newGuest $row.name;if((Get-Item $p).Length -ne $row.bytes -or (Get-FileHash $p -Algorithm SHA256).Hash -ne $row.sha256){throw 'Copied CLI file mismatch'}}
                [pscustomobject]@{Utc=[DateTime]::UtcNow.ToString('o');Guest=$env:COMPUTERNAME;Package=$newGuest;NewExeHash=(Get-FileHash (Join-Path $newGuest 'Kermaria.PilotCli.Lab.exe') -Algorithm SHA256).Hash;VerifiedBaseFiles=@($oldFiles).Count;VerifiedChangedFiles=@($rows).Count;Service=(Get-Service KermariaVpnLabAgent).Status.ToString()}
            }
        }finally{Remove-PSSession $session}
    }
    $result|ConvertTo-Json -Depth 5|Set-Content -LiteralPath (Join-Path $PSScriptRoot 'scm-identity-cli-C2-stage.json') -Encoding utf8
    $result|ConvertTo-Json -Depth 4
}finally{Remove-PSSession $hostSession}
